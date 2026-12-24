package checklist

import (
	"testing"

	"github.com/husainH1/appsec-hunter/internal/model"
)

func TestEvaluateChecklist(t *testing.T) {
	findings := []model.Finding{
		{ID: "MG-001", Severity: model.SeverityHigh, MASVS: "MASVS-RESILIENCE"},
		{ID: "MG-030", Severity: model.SeverityHigh, MASVS: "MASVS-CRYPTO"},
		{ID: "MG-023-PASS", Severity: model.SeverityPass, MASVS: "MASVS-STORAGE"},
		{ID: "MG-003-PASS", Severity: model.SeverityPass, MASVS: "MASVS-STORAGE"},
	}
	items, sum := Evaluate(findings)
	if sum.Total != len(items) || sum.Total < 30 {
		t.Fatalf("unexpected checklist size: total=%d len=%d", sum.Total, len(items))
	}
	if sum.Fail < 2 {
		t.Fatalf("expected at least 2 FAIL checklist items, got %d", sum.Fail)
	}
	byID := map[string]model.ChecklistItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	if byID["CHK-COD-01"].Status != "FAIL" {
		t.Fatalf("expected CHK-COD-01 FAIL, got %s", byID["CHK-COD-01"].Status)
	}
	if byID["CHK-CRY-04"].Status != "FAIL" {
		t.Fatalf("expected CHK-CRY-04 FAIL, got %s", byID["CHK-CRY-04"].Status)
	}
	if byID["CHK-STG-08"].Status != "PASS" {
		t.Fatalf("expected CHK-STG-08 PASS, got %s", byID["CHK-STG-08"].Status)
	}
	if byID["CHK-AUT-01"].Status != "MANUAL" {
		t.Fatalf("expected CHK-AUT-01 MANUAL, got %s", byID["CHK-AUT-01"].Status)
	}
}
