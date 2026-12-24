package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"strings"

	"github.com/husainH1/appsec-hunter/internal/model"
)

// FormatTable renders a crisp CLI table summary.
func FormatTable(res model.ScanResult, color bool) string {
	var b strings.Builder
	c := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}

	b.WriteString(c("1;36", "\n  AppSec Hunter") + " — Unified Defensive Android & iOS Security Auditor " + c("2", "["+res.Version+"]\n"))
	b.WriteString(fmt.Sprintf("  Target : %s\n", res.Target))
	b.WriteString(fmt.Sprintf("  Score  : %s  (High: %d | Medium: %d | Low: %d | Info: %d | Pass: %d)\n\n",
		scoreLabel(res.Summary.Score, color),
		res.Summary.High, res.Summary.Medium, res.Summary.Low, res.Summary.Info, res.Summary.Pass))

	if len(res.Adapters) > 0 {
		b.WriteString(c("1", "  ADAPTERS\n"))
		for _, a := range res.Adapters {
			statusCol := "32"
			if a.Status == "unavailable" || a.Status == "skipped" {
				statusCol = "33"
			} else if a.Status == "error" {
				statusCol = "31"
			}
			b.WriteString(fmt.Sprintf("  %-20s %-12s %s\n", a.Name, c(statusCol, strings.ToUpper(a.Status)), a.Message))
		}
		b.WriteString("\n")
	}

	b.WriteString(fmt.Sprintf("  %-14s %-8s %-17s %-16s %s\n", "ID", "SEV", "ENGINE", "MASVS", "TITLE"))
	b.WriteString("  " + strings.Repeat("-", 96) + "\n")
	for _, f := range res.Findings {
		col := "36"
		switch f.Severity {
		case model.SeverityHigh:
			col = "1;31"
		case model.SeverityMedium:
			col = "33"
		case model.SeverityPass:
			col = "32"
		}
		b.WriteString(fmt.Sprintf("  %-14s %s %-17s %-16s %s\n",
			f.ID, c(col, fmt.Sprintf("%-8s", f.Severity)), truncate(f.Engine, 16), f.MASVS, f.Title))
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		if loc != "" {
			b.WriteString(c("2", fmt.Sprintf("                 └─ %s\n", loc)))
		}
	}
	b.WriteString("\n")
	return b.String()
}

// FormatJSON renders pretty-printed JSON.
func FormatJSON(res model.ScanResult) ([]byte, error) {
	return json.MarshalIndent(res, "", "  ")
}

// FormatMarkdown renders a GitHub/PR-ready Markdown audit report.
func FormatMarkdown(res model.ScanResult) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# AppSec Hunter Audit Report — `%s`\n\n", res.Target))
	b.WriteString(fmt.Sprintf("**Hardening Score:** `%d / 100`  \n", res.Summary.Score))
	b.WriteString(fmt.Sprintf("**Summary:** High: `%d` · Medium: `%d` · Low: `%d` · Info: `%d` · Pass: `%d`\n\n",
		res.Summary.High, res.Summary.Medium, res.Summary.Low, res.Summary.Info, res.Summary.Pass))

	b.WriteString("| ID | Severity | Engine | MASVS | Finding | File |\n")
	b.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- |\n")
	for _, f := range res.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s | `%s` |\n",
			f.ID, f.Severity, f.Engine, f.MASVS, escapePipe(f.Title), loc))
	}
	if len(res.Checklist) > 0 {
		b.WriteString(fmt.Sprintf("\n## OWASP MASVS Checklist Coverage (`%d%%` automated — Pass: `%d` · Fail: `%d` · Manual: `%d`)\n\n",
			res.ChecklistSummary.CoveragePct, res.ChecklistSummary.Pass, res.ChecklistSummary.Fail, res.ChecklistSummary.Manual))
		b.WriteString("| ID | Platform | Status | Category | MASVS | Control | Linked Findings |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, it := range res.Checklist {
			linked := "-"
			if len(it.Findings) > 0 {
				linked = strings.Join(it.Findings, ", ")
			}
			plat := strings.ToUpper(it.Platform)
			if plat == "" {
				plat = "ANDROID"
			}
			b.WriteString(fmt.Sprintf("| %s | %s | **%s** | %s | %s | %s | `%s` |\n",
				it.ID, plat, it.Status, escapePipe(it.Category), it.MASVS, escapePipe(it.Title), linked))
		}
	}
	return b.String()
}

// FormatSARIF renders SARIF 2.1.0 JSON for GitHub Code Scanning / CI integrations.
func FormatSARIF(res model.ScanResult) ([]byte, error) {
	results := make([]map[string]any, 0)
	for _, f := range res.Findings {
		if f.Severity == model.SeverityPass {
			continue
		}
		level := "note"
		switch f.Severity {
		case model.SeverityHigh:
			level = "error"
		case model.SeverityMedium:
			level = "warning"
		}
		line := f.Line
		if line <= 0 {
			line = 1
		}
		results = append(results, map[string]any{
			"ruleId":  f.ID,
			"level":   level,
			"message": map[string]string{"text": f.Title + " — " + f.Remediation},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]string{"uri": f.File},
						"region":           map[string]int{"startLine": line},
					},
				},
			},
		})
	}
	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    "AppSec Hunter",
						"version": res.Version,
					},
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(sarif, "", "  ")
}

// FormatHTML renders a clean standalone HTML audit report.
func FormatHTML(res model.ScanResult) string {
	var rows bytes.Buffer
	for _, f := range res.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		rows.WriteString(fmt.Sprintf(
			"<tr><td><code>%s</code></td><td><span class='sev %s'>%s</span></td><td>%s</td><td>%s</td><td><strong>%s</strong><br><small>%s</small></td><td><code>%s</code></td></tr>\n",
			html.EscapeString(f.ID), strings.ToLower(f.Severity), html.EscapeString(f.Severity),
			html.EscapeString(f.Engine), html.EscapeString(f.MASVS),
			html.EscapeString(f.Title), html.EscapeString(f.Remediation),
			html.EscapeString(loc),
		))
	}
	var chkHTML bytes.Buffer
	if len(res.Checklist) > 0 {
		var cRows bytes.Buffer
		for _, it := range res.Checklist {
			cls := "low"
			switch it.Status {
			case "FAIL":
				cls = "high"
			case "PASS":
				cls = "pass"
			case "MANUAL":
				cls = "medium"
			}
			linked := "—"
			if len(it.Findings) > 0 {
				linked = strings.Join(it.Findings, ", ")
			}
			plat := strings.ToUpper(it.Platform)
			if plat == "" {
				plat = "ANDROID"
			}
			cRows.WriteString(fmt.Sprintf(
				"<tr><td><code>%s</code></td><td><span class='sev low'>%s</span></td><td><span class='sev %s'>%s</span></td><td>%s</td><td><strong>%s</strong><br><small>%s</small></td><td><code>%s</code></td></tr>\n",
				html.EscapeString(it.ID), html.EscapeString(plat), cls, html.EscapeString(it.Status),
				html.EscapeString(it.Category),
				html.EscapeString(it.Title), html.EscapeString(it.Guidance),
				html.EscapeString(linked),
			))
		}
		chkHTML.WriteString(fmt.Sprintf(
			`<div class="card" style="overflow-x:auto"><h2 style="margin:0 0 8px;font-size:18px">OWASP MASVS Checklist Coverage (%d%% Automated)</h2><div class="stats" style="margin-bottom:12px"><div class="pill">Total: <strong>%d</strong></div><div class="pill">Pass: <strong style="color:#00e5a0">%d</strong></div><div class="pill">Fail: <strong style="color:#f87171">%d</strong></div><div class="pill">Manual Review: <strong style="color:#fbbf24">%d</strong></div></div><table><thead><tr><th>ID</th><th>Platform</th><th>Status</th><th>Category</th><th>Control &amp; Guidance</th><th>Linked IDs</th></tr></thead><tbody>%s</tbody></table></div>`,
			res.ChecklistSummary.CoveragePct, res.ChecklistSummary.Total, res.ChecklistSummary.Pass, res.ChecklistSummary.Fail, res.ChecklistSummary.Manual, cRows.String(),
		))
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AppSec Hunter Report — %s</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0b1324;color:#e2e8f0;margin:0;padding:24px}
  .wrap{max-width:1160px;margin:0 auto}
  .card{background:#111a2e;border:1px solid #1e293b;border-radius:14px;padding:20px;margin-bottom:16px}
  h1{margin:0 0 6px;font-size:22px}
  .stats{display:flex;gap:14px;flex-wrap:wrap;margin-top:12px;font-size:13px}
  .pill{padding:6px 12px;border-radius:999px;background:#0f172a;border:1px solid #1e293b}
  table{width:100%%;border-collapse:collapse;font-size:13px}
  th,td{padding:10px 8px;border-bottom:1px solid #1e293b;text-align:left;vertical-align:top}
  small{color:#94a3b8}
  code{font-family:ui-monospace,monospace;font-size:12px;color:#38bdf8}
  .sev{padding:2px 8px;border-radius:999px;font-weight:700;font-size:11px}
  .sev.high{background:rgba(248,113,113,.15);color:#f87171}
  .sev.medium{background:rgba(251,191,36,.15);color:#fbbf24}
  .sev.low,.sev.info{background:rgba(56,189,248,.15);color:#38bdf8}
  .sev.pass{background:rgba(0,229,160,.15);color:#00e5a0}
</style>
</head>
<body><div class="wrap">
  <div class="card">
    <h1>AppSec Hunter Audit Report</h1>
    <div style="color:#94a3b8;font-size:13px">Target: <code>%s</code> · Version: %s</div>
    <div class="stats">
      <div class="pill">Score: <strong>%d / 100</strong></div>
      <div class="pill">High: <strong>%d</strong></div>
      <div class="pill">Medium: <strong>%d</strong></div>
      <div class="pill">Low: <strong>%d</strong></div>
      <div class="pill">Info: <strong>%d</strong></div>
      <div class="pill">Pass: <strong>%d</strong></div>
    </div>
  </div>
  <div class="card" style="overflow-x:auto">
    <table>
      <thead><tr><th>ID</th><th>Severity</th><th>Engine</th><th>MASVS</th><th>Finding &amp; Fix</th><th>Location</th></tr></thead>
      <tbody>%s</tbody>
    </table>
  </div>
  %s
</div></body></html>`,
		html.EscapeString(res.Target), html.EscapeString(res.Target), html.EscapeString(res.Version),
		res.Summary.Score, res.Summary.High, res.Summary.Medium, res.Summary.Low, res.Summary.Info, res.Summary.Pass,
		rows.String(),
		chkHTML.String(),
	)
}

func scoreLabel(score int, color bool) string {
	txt := fmt.Sprintf("%d/100", score)
	if !color {
		return txt
	}
	if score >= 85 {
		return "\x1b[1;32m" + txt + " (Strong)\x1b[0m"
	}
	if score >= 60 {
		return "\x1b[1;33m" + txt + " (Needs Review)\x1b[0m"
	}
	return "\x1b[1;31m" + txt + " (At Risk)\x1b[0m"
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "…"
}

func escapePipe(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}
