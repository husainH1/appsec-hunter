package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/husainH1/appsec-hunter/internal/adapters"
	"github.com/husainH1/appsec-hunter/internal/model"
)

func TestServerEndpoints(t *testing.T) {
	srv := New("0.6.0", "../../examples/sample-android-app", adapters.DefaultSpecs())
	h := srv.Handler()

	// 1. /api/results (with checklist + 6-stage pipeline)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/results", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/results status=%d", rec.Code)
	}
	var res map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("invalid /api/results json: %v", err)
	}
	if res["version"] != "0.6.0" {
		t.Fatalf("expected version 0.6.0, got %v", res["version"])
	}
	if chk, ok := res["checklist"].([]any); !ok || len(chk) != 56 {
		t.Fatalf("expected 56 dual-platform checklist controls, got %T len=%d", res["checklist"], len(chk))
	}
	if pipe, ok := res["pipeline"].([]any); !ok || len(pipe) != 6 {
		t.Fatalf("expected 6 pipeline stages, got %T len=%d", res["pipeline"], len(pipe))
	}

	// 2. /api/history
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/history", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/history status=%d", rec.Code)
	}
	var hist []model.HistoryEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &hist); err != nil || len(hist) != 1 {
		t.Fatalf("expected 1 history entry, got len=%d err=%v", len(hist), err)
	}

	// 3. /api/check-snippet (Android + iOS)
	body := bytes.NewBufferString(`{"kind":"manifest","content":"<manifest><application android:debuggable=\"true\"/></manifest>"}`)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/check-snippet", body))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("MG-001")) {
		t.Fatalf("manifest snippet check failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	pbody := bytes.NewBufferString(`{"kind":"plist","content":"<plist><dict><key>NSAllowsArbitraryLoads</key><true/></dict></plist>"}`)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/check-snippet", pbody))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("IOS-001")) {
		t.Fatalf("plist snippet check failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. Root static HTML
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("AppSec Hunter")) {
		t.Fatalf("GET / failed: status=%d", rec.Code)
	}
}

func makeMultipartUpload(t *testing.T, fieldName, fileName string, data []byte) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile(fieldName, fileName)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return &buf, mw.FormDataContentType()
}

func TestUploadZipAndGuardrails(t *testing.T) {
	srv := New("0.6.0", "../../examples/sample-android-app", adapters.DefaultSpecs())
	h := srv.Handler()

	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	add := func(name, content string) {
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		_, _ = fw.Write([]byte(content))
	}
	add("app/src/main/AndroidManifest.xml", `<manifest><application android:debuggable="true" android:usesCleartextTraffic="true"/></manifest>`)
	add("app/res/drawable/logo.png", "binary-ignored")
	add("../evil/AndroidManifest.xml", `<manifest><application/></manifest>`)
	_ = zw.Close()

	body, ct := makeMultipartUpload(t, "file", "my-app.zip", zbuf.Bytes())
	req := httptest.NewRequest(http.MethodPost, "/api/upload", body)
	req.Header.Set("Content-Type", ct)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	var up uploadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &up); err != nil {
		t.Fatalf("decode uploadResponse: %v", err)
	}
	if up.ExtractedFiles != 1 || up.SkippedFiles != 1 || up.BlockedEntries != 1 {
		t.Fatalf("unexpected counts: extracted=%d skipped=%d blocked=%d", up.ExtractedFiles, up.SkippedFiles, up.BlockedEntries)
	}
	if len(up.Result.Pipeline) != 6 {
		t.Fatalf("expected 6 pipeline stages in upload result, got %d", len(up.Result.Pipeline))
	}
	if up.Result.Summary.High < 2 {
		t.Fatalf("expected at least 2 HIGH findings, got %d", up.Result.Summary.High)
	}

	// Verify upload was added to session history (initial + upload = 2 entries)
	hrec := httptest.NewRecorder()
	h.ServeHTTP(hrec, httptest.NewRequest(http.MethodGet, "/api/history", nil))
	var hist []model.HistoryEntry
	if err := json.Unmarshal(hrec.Body.Bytes(), &hist); err != nil || len(hist) != 2 {
		t.Fatalf("expected 2 history entries after upload, got %d (err=%v)", len(hist), err)
	}

	// Compiled APK detection should return 422 with clear guidance.
	var apkBuf bytes.Buffer
	aw := zip.NewWriter(&apkBuf)
	fw, _ := aw.Create("classes.dex")
	_, _ = fw.Write([]byte("dex"))
	mw2, _ := aw.Create("AndroidManifest.xml")
	_, _ = mw2.Write([]byte{0x03, 0x00, 0x08, 0x00, 0x01})
	_ = aw.Close()

	body, ct = makeMultipartUpload(t, "file", "app.apk", apkBuf.Bytes())
	req = httptest.NewRequest(http.MethodPost, "/api/upload", body)
	req.Header.Set("Content-Type", ct)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for compiled APK, got %d: %s", rec.Code, rec.Body.String())
	}
}
