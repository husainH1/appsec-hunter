package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/husainH1/appsec-hunter/internal/adapters"
)

func TestServerEndpoints(t *testing.T) {
	srv := New("0.3.0", "../../examples/sample-android-app", adapters.DefaultSpecs())
	h := srv.Handler()

	// 1. /api/results
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/results", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/results status=%d", rec.Code)
	}
	var res map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("invalid /api/results json: %v", err)
	}
	if res["version"] != "0.3.0" {
		t.Fatalf("expected version 0.3.0, got %v", res["version"])
	}

	// 2. /api/mobile-lab
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/mobile-lab", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/mobile-lab status=%d", rec.Code)
	}
	var tools []mobileLabTool
	if err := json.Unmarshal(rec.Body.Bytes(), &tools); err != nil {
		t.Fatalf("invalid /api/mobile-lab json: %v", err)
	}
	if len(tools) != 10 {
		t.Fatalf("expected 10 mobile-lab tools, got %d", len(tools))
	}

	// 3. /api/check-snippet
	body := bytes.NewBufferString(`{"kind":"manifest","content":"<manifest><application android:debuggable=\"true\"/></manifest>"}`)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/check-snippet", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/check-snippet status=%d", rec.Code)
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("MG-001")) {
		t.Fatalf("expected MG-001 finding in snippet check, got %s", rec.Body.String())
	}

	// 4. Root static HTML
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("AppSec Hunter")) {
		t.Fatalf("GET / failed: status=%d", rec.Code)
	}
}
