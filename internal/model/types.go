package model

import "time"

// Severity levels ordered from highest to lowest risk.
const (
	SeverityHigh   = "HIGH"
	SeverityMedium = "MEDIUM"
	SeverityLow    = "LOW"
	SeverityInfo   = "INFO"
	SeverityPass   = "PASS"
)

// Finding represents a normalized static configuration or security hygiene finding.
type Finding struct {
	ID             string `json:"id"`
	Severity       string `json:"severity"`
	Engine         string `json:"engine"`
	MASVS          string `json:"masvs"`
	Title          string `json:"title"`
	File           string `json:"file"`
	Line           int    `json:"line,omitempty"`
	Summary        string `json:"summary"`
	Current        string `json:"current,omitempty"`
	Recommended    string `json:"recommended,omitempty"`
	Remediation    string `json:"remediation"`
	Weight         int    `json:"weight"`
	ReferenceURL   string `json:"reference_url,omitempty"`
}

// AdapterResult captures execution status for an integrated defensive adapter.
type AdapterResult struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Installed   bool   `json:"installed"`
	Executed    bool   `json:"executed"`
	Status      string `json:"status"` // ok, skipped, unavailable, error
	Findings    int    `json:"findings"`
	DurationMs  int64  `json:"duration_ms"`
	Description string `json:"description"`
	Message     string `json:"message,omitempty"`
}

// ScanSummary holds aggregate counters and hardening score.
type ScanSummary struct {
	Score  int `json:"score"`
	High   int `json:"high"`
	Medium int `json:"medium"`
	Low    int `json:"low"`
	Info   int `json:"info"`
	Pass   int `json:"pass"`
	Total  int `json:"total"`
}

// ChecklistItem maps an OWASP MASVS / MASTG security checklist control to scan evidence.
type ChecklistItem struct {
	ID       string   `json:"id"`
	Platform string   `json:"platform"` // android, ios
	Category string   `json:"category"`
	MASVS    string   `json:"masvs"`
	Title    string   `json:"title"`
	Status   string   `json:"status"` // PASS, FAIL, MANUAL
	Mode     string   `json:"mode"`   // auto, hybrid, manual
	Findings []string `json:"findings,omitempty"`
	Guidance string   `json:"guidance"`
}

// ChecklistSummary summarizes checklist completion and status counts.
type ChecklistSummary struct {
	Total       int `json:"total"`
	Pass        int `json:"pass"`
	Fail        int `json:"fail"`
	Manual      int `json:"manual"`
	CoveragePct int `json:"coverage_pct"`
}

// PipelineStage represents a single step inside the structured defensive AppSec workflow.
type PipelineStage struct {
	ID        string `json:"id"`
	Order     int    `json:"order"`
	Name      string `json:"name"`
	Status    string `json:"status"` // done, warn
	Summary   string `json:"summary"`
	Detail    string `json:"detail"`
	TargetTab string `json:"target_tab"`
}

// HistoryEntry records a lightweight snapshot of a completed scan for trend comparison.
type HistoryEntry struct {
	ID        string    `json:"id"`
	Target    string    `json:"target"`
	Timestamp time.Time `json:"timestamp"`
	Score     int       `json:"score"`
	High      int       `json:"high"`
	Medium    int       `json:"medium"`
	Low       int       `json:"low"`
	Pass      int       `json:"pass"`
	Total     int       `json:"total"`
}

// ScanResult is the unified output emitted across CLI, Web GUI, MCP, and exporters.
type ScanResult struct {
	Tool             string           `json:"tool"`
	Version          string           `json:"version"`
	Target           string           `json:"target"`
	Timestamp        time.Time        `json:"timestamp"`
	Summary          ScanSummary      `json:"summary"`
	Domains          map[string]int   `json:"domains"`
	Adapters         []AdapterResult  `json:"adapters"`
	Findings         []Finding        `json:"findings"`
	Checklist        []ChecklistItem  `json:"checklist,omitempty"`
	ChecklistSummary ChecklistSummary `json:"checklist_summary,omitempty"`
	Pipeline         []PipelineStage  `json:"pipeline,omitempty"`
}

// SeverityRank returns a sortable numeric priority (higher = more severe).
func SeverityRank(sev string) int {
	switch sev {
	case SeverityHigh:
		return 5
	case SeverityMedium:
		return 4
	case SeverityLow:
		return 3
	case SeverityInfo:
		return 2
	case SeverityPass:
		return 1
	default:
		return 0
	}
}

// ComputeSummary calculates counts, score (0-100), and domain health percentages.
func ComputeSummary(findings []Finding) (ScanSummary, map[string]int) {
	var s ScanSummary
	score := 100
	domainTotal := map[string]int{}
	domainPass := map[string]int{}

	for _, f := range findings {
		s.Total++
		if f.MASVS != "" {
			domainTotal[f.MASVS]++
		}
		switch f.Severity {
		case SeverityHigh:
			s.High++
			score -= f.Weight
		case SeverityMedium:
			s.Medium++
			score -= f.Weight
		case SeverityLow:
			s.Low++
			score -= f.Weight
		case SeverityInfo:
			s.Info++
			score -= f.Weight
		case SeverityPass:
			s.Pass++
			if f.MASVS != "" {
				domainPass[f.MASVS]++
			}
		}
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	s.Score = score

	domains := make(map[string]int, len(domainTotal))
	for k, total := range domainTotal {
		if total > 0 {
			domains[k] = (domainPass[k] * 100) / total
		}
	}
	return s, domains
}
