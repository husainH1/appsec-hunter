package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/husainH1/appsec-hunter/internal/model"
)

func TestFormatsAndEmptySARIF(t *testing.T) {
	passOnly := model.ScanResult{
		Tool:    "appsec-hunter",
		Version: "0.7.0",
		Target:  "sample-app",
		Summary: model.ScanSummary{Score: 100, Pass: 1, Total: 1},
		Findings: []model.Finding{
			{ID: "MG-005-PASS", Severity: model.SeverityPass, Engine: "AppSec Hunter", MASVS: "MASVS-NETWORK", Title: "System CAs only", File: "nsc.xml"},
		},
	}

	tbl := FormatTable(passOnly, false)
	if !strings.Contains(tbl, "Android & iOS") || !strings.Contains(tbl, "100/100") {
		t.Fatalf("unexpected table header: %s", tbl)
	}

	rawSARIF, err := FormatSARIF(passOnly)
	if err != nil {
		t.Fatalf("FormatSARIF failed: %v", err)
	}
	var doc struct {
		Runs []struct {
			Results []any `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(rawSARIF, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if len(doc.Runs) != 1 || doc.Runs[0].Results == nil || len(doc.Runs[0].Results) != 0 {
		t.Fatalf("expected non-nil empty SARIF results array, got %s", string(rawSARIF))
	}

	xss := model.ScanResult{
		Tool:    "appsec-hunter",
		Version: "0.7.0",
		Target:  "<script>alert(1)</script>",
		Summary: model.ScanSummary{Score: 90, High: 1, Total: 1},
		Findings: []model.Finding{
			{ID: "MG-001", Severity: model.SeverityHigh, Engine: "AppSec Hunter", MASVS: "MASVS-CODE", Title: "Bad | <tag>", File: "App.kt", Line: 4, Remediation: "Fix it"},
		},
	}
	htmlOut := FormatHTML(xss)
	if strings.Contains(htmlOut, "<script>alert(1)</script>") {
		t.Fatal("HTML export failed to escape script tag")
	}
	mdOut := FormatMarkdown(xss)
	if !strings.Contains(mdOut, `Bad \| <tag>`) {
		t.Fatalf("Markdown export did not escape pipe: %s", mdOut)
	}
}
