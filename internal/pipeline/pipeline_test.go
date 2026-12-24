package pipeline

import (
	"context"
	"testing"

	"github.com/husainH1/appsec-hunter/internal/adapters"
	"github.com/husainH1/appsec-hunter/internal/model"
)

func TestBuildDetectsDualPlatform(t *testing.T) {
	res := model.ScanResult{
		Findings: []model.Finding{
			{ID: "MG-001", Severity: model.SeverityHigh, File: "AndroidManifest.xml"},
			{ID: "IOS-001", Severity: model.SeverityHigh, File: "Info.plist"},
			{ID: "MG-020", Severity: model.SeverityMedium, File: "Main.kt"},
		},
		Summary:          model.ScanSummary{Score: 70, High: 2, Medium: 1, Total: 3},
		ChecklistSummary: model.ChecklistSummary{Total: 56, Fail: 3, Pass: 2, Manual: 51, CoveragePct: 9},
		Adapters: []model.AdapterResult{
			{ID: "bash-hygiene", Installed: true, Executed: true},
			{ID: "semgrep", Installed: false, Executed: false},
		},
	}

	stages := Build(res)
	if len(stages) != 6 {
		t.Fatalf("expected 6 pipeline stages, got %d", len(stages))
	}
	if stages[0].Status != "done" || stages[1].Status != "warn" || stages[2].Status != "warn" {
		t.Fatalf("unexpected stage statuses: %+v", stages[:3])
	}
	if stages[0].Summary != "Android + iOS detected • 3 file(s) mapped" {
		t.Fatalf("unexpected intake summary: %q", stages[0].Summary)
	}
}

func TestExecuteSampleProject(t *testing.T) {
	res, err := Execute(context.Background(), "0.7.0", "../../examples/sample-android-app", "sample-android-app", adapters.DefaultSpecs(), nil)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if res.Version != "0.7.0" || res.Tool != "appsec-hunter" {
		t.Fatalf("unexpected header: tool=%s version=%s", res.Tool, res.Version)
	}
	if len(res.Pipeline) != 6 {
		t.Fatalf("expected 6 pipeline stages, got %d", len(res.Pipeline))
	}
	if res.ChecklistSummary.Total != 56 {
		t.Fatalf("expected 56 checklist controls, got %d", res.ChecklistSummary.Total)
	}
	if len(res.Findings) == 0 {
		t.Fatal("expected findings on sample Android app")
	}
}
