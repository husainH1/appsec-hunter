package pipeline

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/husainH1/appsec-hunter/internal/adapters"
	"github.com/husainH1/appsec-hunter/internal/checklist"
	"github.com/husainH1/appsec-hunter/internal/model"
	"github.com/husainH1/appsec-hunter/internal/scanner"
)

// Execute runs the full defensive scan, optional adapters, scoring, checklist mapping, and 6-stage pipeline builder.
func Execute(ctx context.Context, version, dir, displayTarget string, specs []adapters.Spec, allow map[string]bool) (model.ScanResult, error) {
	findings, err := scanner.ScanDirectory(dir)
	if err != nil {
		return model.ScanResult{}, err
	}
	extFindings, adapterRes := adapters.RunSelected(ctx, specs, dir, allow)
	findings = append(findings, extFindings...)

	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := model.SeverityRank(findings[i].Severity), model.SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return findings[i].ID < findings[j].ID
	})

	summary, domains := model.ComputeSummary(findings)
	chkItems, chkSum := checklist.Evaluate(findings)
	res := model.ScanResult{
		Tool:             "appsec-hunter",
		Version:          version,
		Target:           displayTarget,
		Timestamp:        time.Now().UTC(),
		Summary:          summary,
		Domains:          domains,
		Adapters:         adapterRes,
		Findings:         findings,
		Checklist:        chkItems,
		ChecklistSummary: chkSum,
	}
	res.Pipeline = Build(res)
	return res, nil
}

// Build computes the 6-stage structured defensive AppSec workflow summary from a completed ScanResult.
func Build(res model.ScanResult) []model.PipelineStage {
	uniqueFiles := map[string]bool{}
	hasAndroid, hasIOS := false, false
	configIssues, sourceIssues := 0, 0

	for _, f := range res.Findings {
		if f.File != "" {
			uniqueFiles[f.File] = true
		}
		if strings.HasPrefix(f.ID, "IOS-") {
			hasIOS = true
		} else if strings.HasPrefix(f.ID, "MG-") {
			hasAndroid = true
		}
		if f.Severity == model.SeverityPass {
			continue
		}
		if strings.HasPrefix(f.ID, "MG-00") || strings.HasPrefix(f.ID, "MG-01") || strings.HasPrefix(f.ID, "BH-") ||
			strings.HasPrefix(f.ID, "IOS-001") || strings.HasPrefix(f.ID, "IOS-002") ||
			strings.HasPrefix(f.ID, "IOS-003") || strings.HasPrefix(f.ID, "IOS-004") || strings.HasPrefix(f.ID, "IOS-005") {
			configIssues++
		} else {
			sourceIssues++
		}
	}

	plats := []string{}
	if hasAndroid {
		plats = append(plats, "Android")
	}
	if hasIOS {
		plats = append(plats, "iOS")
	}
	platLabel := "Mobile"
	if len(plats) > 0 {
		platLabel = strings.Join(plats, " + ")
	}

	adaptersReady, adaptersRan := 0, 0
	for _, a := range res.Adapters {
		if a.Installed {
			adaptersReady++
		}
		if a.Executed {
			adaptersRan++
		}
	}

	cfgStatus := "done"
	if configIssues > 0 {
		cfgStatus = "warn"
	}
	sastStatus := "done"
	if sourceIssues > 0 {
		sastStatus = "warn"
	}
	chkStatus := "done"
	if res.ChecklistSummary.Fail > 0 {
		chkStatus = "warn"
	}
	remStatus := "done"
	if res.Summary.High > 0 {
		remStatus = "warn"
	}

	return []model.PipelineStage{
		{
			ID:        "intake",
			Order:     1,
			Name:      "Intake & Scope",
			Status:    "done",
			Summary:   fmt.Sprintf("%s detected • %d file(s) mapped", platLabel, len(uniqueFiles)),
			Detail:    "Validated project archive/directory safely with path-traversal protection and classified Android/iOS surfaces.",
			TargetTab: "upload",
		},
		{
			ID:        "config",
			Order:     2,
			Name:      "Manifest & Config Audit",
			Status:    cfgStatus,
			Summary:   fmt.Sprintf("%d config issue(s) flagged", configIssues),
			Detail:    "Audited AndroidManifest.xml, network_security_config.xml, build.gradle(.kts), Info.plist, .entitlements, .properties, and .env files.",
			TargetTab: "dash",
		},
		{
			ID:        "sast",
			Order:     3,
			Name:      "Static Source & Adapters",
			Status:    sastStatus,
			Summary:   fmt.Sprintf("%d source finding(s) • %d/%d adapter(s) executed", sourceIssues, adaptersRan, len(res.Adapters)),
			Detail:    fmt.Sprintf("Evaluated Kotlin/Java/Swift/Obj-C defensive rules and executed %d installed static adapter(s) (%d ready).", adaptersRan, adaptersReady),
			TargetTab: "adapters",
		},
		{
			ID:        "checklist",
			Order:     4,
			Name:      "MASVS Checklist Mapping",
			Status:    chkStatus,
			Summary:   fmt.Sprintf("%d%% automated • %d fail / %d pass / %d manual", res.ChecklistSummary.CoveragePct, res.ChecklistSummary.Fail, res.ChecklistSummary.Pass, res.ChecklistSummary.Manual),
			Detail:    fmt.Sprintf("Mapped live findings across %d structured OWASP MASVS / MASTG Android & iOS controls.", res.ChecklistSummary.Total),
			TargetTab: "checklist",
		},
		{
			ID:        "remediation",
			Order:     5,
			Name:      "Remediation Plan",
			Status:    remStatus,
			Summary:   fmt.Sprintf("Score %d/100 • %d High, %d Med, %d Low/Info", res.Summary.Score, res.Summary.High, res.Summary.Medium, res.Summary.Low+res.Summary.Info),
			Detail:    "Ranked issues by severity with diff-style fix snippets, OWASP references, and opt-in AI remediation explanations.",
			TargetTab: "dash",
		},
		{
			ID:        "export",
			Order:     6,
			Name:      "Executive Report Export",
			Status:    "done",
			Summary:   "4 downloadable formats ready",
			Detail:    "Generated structured JSON, Markdown, SARIF 2.1.0, and standalone HTML reports including checklist coverage tables.",
			TargetTab: "export",
		},
	}
}
