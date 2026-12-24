package ai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/husainH1/appsec-hunter/internal/model"
)

func TestRedactSecretsAndBearer(t *testing.T) {
	in := `api_key="supersecret12345" Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef`
	out := Redact(in)
	if strings.Contains(out, "supersecret12345") || strings.Contains(out, "eyJhbGciOiJIUzI1NiJ9") {
		t.Fatalf("Redact leaked sensitive token: %q", out)
	}
}

func TestExplainGeminiUsesHeaderNotQueryParam(t *testing.T) {
	var gotHeader, gotQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("x-goog-api-key")
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"Fix summary"}]}}]}`))
	}))
	defer ts.Close()

	t.Setenv("GEMINI_API_KEY", "test-key-value")
	t.Setenv("GEMINI_BASE_URL", ts.URL)

	out, err := Explain(context.Background(), Config{Provider: "gemini", Model: "gemini-2.5-flash"}, model.Finding{
		ID: "MG-001", Severity: "HIGH", MASVS: "MASVS-NETWORK", Title: "Cleartext",
	})
	if err != nil {
		t.Fatalf("Explain failed: %v", err)
	}
	if out != "Fix summary" {
		t.Fatalf("unexpected reply: %q", out)
	}
	if gotHeader != "test-key-value" {
		t.Fatalf("expected x-goog-api-key header, got %q", gotHeader)
	}
	if gotQuery != "" {
		t.Fatalf("expected no API key in query string, got %q", gotQuery)
	}
}

func TestExplainUnsupportedProvider(t *testing.T) {
	if _, err := Explain(context.Background(), Config{Provider: "invalid"}, model.Finding{}); err == nil {
		t.Fatal("expected error for unsupported provider")
	}
}
