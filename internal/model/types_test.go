package model

import "testing"

func TestSeverityRank(t *testing.T) {
	if !(SeverityRank(SeverityHigh) > SeverityRank(SeverityMedium) &&
		SeverityRank(SeverityMedium) > SeverityRank(SeverityLow) &&
		SeverityRank(SeverityLow) > SeverityRank(SeverityInfo) &&
		SeverityRank(SeverityInfo) > SeverityRank(SeverityPass) &&
		SeverityRank(SeverityPass) > SeverityRank("UNKNOWN")) {
		t.Fatal("unexpected severity rank ordering")
	}
}

func TestComputeSummaryAndClamping(t *testing.T) {
	sum, domains := ComputeSummary([]Finding{
		{Severity: SeverityHigh, MASVS: "MASVS-NETWORK", Weight: 80},
		{Severity: SeverityHigh, MASVS: "MASVS-NETWORK", Weight: 50},
		{Severity: SeverityPass, MASVS: "MASVS-NETWORK", Weight: 0},
		{Severity: SeverityPass, MASVS: "MASVS-STORAGE", Weight: 0},
	})
	if sum.Score != 0 {
		t.Fatalf("expected score clamped to 0, got %d", sum.Score)
	}
	if sum.High != 2 || sum.Pass != 2 || sum.Total != 4 {
		t.Fatalf("unexpected counts: %+v", sum)
	}
	if domains["MASVS-NETWORK"] != 33 || domains["MASVS-STORAGE"] != 100 {
		t.Fatalf("unexpected domain scores: %+v", domains)
	}
}
