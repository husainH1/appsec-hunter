package adapters

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadSpecsFallbackAndInvalidJSON(t *testing.T) {
	specs, err := LoadSpecs("")
	if err != nil {
		t.Fatalf("expected default specs for empty path, got %v", err)
	}
	if len(specs) != 5 {
		t.Fatalf("expected 5 default specs, got %d", len(specs))
	}

	missing, err := LoadSpecs(filepath.Join(t.TempDir(), "does-not-exist.json"))
	if err != nil {
		t.Fatalf("expected fallback for missing file, got %v", err)
	}
	if len(missing) != len(specs) {
		t.Fatalf("expected %d fallback specs, got %d", len(specs), len(missing))
	}

	badPath := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpecs(badPath); err == nil {
		t.Fatal("expected error for invalid adapters JSON")
	}
}

func TestConfigMatchesDefaultSpecs(t *testing.T) {
	cfgSpecs, err := LoadSpecs("../../config/adapters.json")
	if err != nil {
		t.Fatalf("failed to load repo config/adapters.json: %v", err)
	}
	defaults := DefaultSpecs()
	if len(cfgSpecs) != len(defaults) {
		t.Fatalf("config len=%d != defaults len=%d", len(cfgSpecs), len(defaults))
	}
	for i := range defaults {
		if cfgSpecs[i].ID != defaults[i].ID || strings.Join(cfgSpecs[i].Args, " ") != strings.Join(defaults[i].Args, " ") {
			t.Fatalf("adapter %d drift: config=%+v default=%+v", i, cfgSpecs[i], defaults[i])
		}
	}
}

func TestIsInstalledEmptyArgsNoPanic(t *testing.T) {
	s := Spec{ID: "bash-hygiene", Binary: "bash", Args: nil}
	if isInstalled(s) {
		t.Fatal("expected bash-hygiene with empty args to report unavailable without panicking")
	}
}

func TestParsersAndErrorHandling(t *testing.T) {
	t.Run("semgrep", func(t *testing.T) {
		raw := []byte(`{"results":[{"check_id":"kotlin.test","path":"App.kt","start":{"line":12},"extra":{"message":"Issue","severity":"ERROR"}}]}`)
		fs, err := parseAdapterOutput(Spec{Name: "Semgrep CE", Parser: "semgrep-json"}, raw)
		if err != nil || len(fs) != 1 || fs[0].Severity != "HIGH" || fs[0].Line != 12 {
			t.Fatalf("unexpected semgrep output: fs=%+v err=%v", fs, err)
		}
	})

	t.Run("gitleaks", func(t *testing.T) {
		raw := []byte(`[{"RuleID":"generic-api-key","Description":"API key","File":"a.properties","StartLine":3}]`)
		fs, err := parseAdapterOutput(Spec{Name: "Gitleaks", Parser: "gitleaks-json"}, raw)
		if err != nil || len(fs) != 1 || fs[0].ID != "GL-001" || !strings.Contains(fs[0].Summary, "redacted") {
			t.Fatalf("unexpected gitleaks output: fs=%+v err=%v", fs, err)
		}
	})

	t.Run("trivy-vulns-and-misconfigs", func(t *testing.T) {
		raw := []byte(`{"Results":[{"Target":"gradle.lockfile","Vulnerabilities":[{"VulnerabilityID":"CVE-2025-0001","PkgName":"okhttp","FixedVersion":"4.12.0","Severity":"HIGH","Title":"Bad TLS"}]},{"Target":"Dockerfile","Misconfigurations":[{"ID":"DS002","Title":"Root user","Description":"Runs as root","Resolution":"Add USER","Severity":"MEDIUM","Status":"FAIL"},{"ID":"DS001","Title":"OK","Status":"PASS"}]}]}`)
		fs, err := parseAdapterOutput(Spec{Name: "Trivy FS", Parser: "trivy-json"}, raw)
		if err != nil || len(fs) != 2 {
			t.Fatalf("expected 1 vuln + 1 failed misconfig, got fs=%+v err=%v", fs, err)
		}
		if fs[0].ID != "TV-001" || fs[1].ID != "TV-MC-002" {
			t.Fatalf("unexpected IDs: %s, %s", fs[0].ID, fs[1].ID)
		}
	})

	t.Run("osv-severity", func(t *testing.T) {
		raw := []byte(`{"results":[{"source":{"path":"Podfile.lock"},"packages":[{"package":{"name":"AFNetworking","version":"3.0"},"vulnerabilities":[{"id":"GHSA-1234","summary":"High issue","database_specific":{"severity":"HIGH"}},{"id":"GHSA-5678","summary":"Default issue"}]}]}]}`)
		fs, err := parseAdapterOutput(Spec{Name: "OSV-Scanner", Parser: "osv-json"}, raw)
		if err != nil || len(fs) != 2 {
			t.Fatalf("expected 2 OSV findings, got fs=%+v err=%v", fs, err)
		}
		if fs[0].Severity != "HIGH" || fs[1].Severity != "MEDIUM" {
			t.Fatalf("unexpected severities: %s, %s", fs[0].Severity, fs[1].Severity)
		}
	})

	t.Run("invalid-json-returns-error", func(t *testing.T) {
		if _, err := parseAdapterOutput(Spec{Name: "Trivy FS", Parser: "trivy-json"}, []byte("{broken")); err == nil {
			t.Fatal("expected parse error for malformed JSON")
		}
		if _, err := parseAdapterOutput(Spec{Name: "Custom", Parser: "nope"}, []byte(`{}`)); err == nil {
			t.Fatal("expected error for unknown parser")
		}
	})
}
