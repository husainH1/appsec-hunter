package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/husainH1/appsec-hunter/internal/model"
)

// Spec describes a defensive static analyzer adapter registered in config/adapters.json.
type Spec struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Binary      string   `json:"binary"`
	Args        []string `json:"args"`
	Parser      string   `json:"parser"` // semgrep-json, gitleaks-json, trivy-json, osv-json, bash-json, none
	Description string   `json:"description"`
	Enabled     bool     `json:"enabled"`
}

// DefaultSpecs lists the safe, built-in defensive static security adapters.
func DefaultSpecs() []Spec {
	return []Spec{
		{
			ID:          "semgrep",
			Name:        "Semgrep CE",
			Kind:        "Source SAST",
			Binary:      "semgrep",
			Args:        []string{"scan", "--config", "auto", "--metrics=off", "--disable-version-check", "--json", "--quiet", "{{TARGET}}"},
			Parser:      "semgrep-json",
			Description: "Open-source static code analysis over Kotlin/Java/Swift/XML source files.",
			Enabled:     true,
		},
		{
			ID:          "gitleaks",
			Name:        "Gitleaks",
			Kind:        "Secret Hygiene",
			Binary:      "gitleaks",
			Args:        []string{"dir", "{{TARGET}}", "--report-format", "json", "--report-path", "-", "--no-banner", "--redact"},
			Parser:      "gitleaks-json",
			Description: "Detects committed API keys, tokens, and secrets with automatic redaction.",
			Enabled:     true,
		},
		{
			ID:          "trivy",
			Name:        "Trivy FS",
			Kind:        "SCA & Misconfig",
			Binary:      "trivy",
			Args:        []string{"fs", "--scanners", "vuln,misconfig", "--format", "json", "--quiet", "{{TARGET}}"},
			Parser:      "trivy-json",
			Description: "Scans lockfiles and configs for known CVEs and IaC misconfigurations.",
			Enabled:     true,
		},
		{
			ID:          "osv-scanner",
			Name:        "OSV-Scanner",
			Kind:        "Dependency SCA",
			Binary:      "osv-scanner",
			Args:        []string{"scan", "source", "-r", "--format", "json", "{{TARGET}}"},
			Parser:      "osv-json",
			Description: "Google's open-source vulnerability scanner backed by osv.dev.",
			Enabled:     true,
		},
		{
			ID:          "bash-hygiene",
			Name:        "Bash Hygiene Pack",
			Kind:        "CI Preflight",
			Binary:      "bash",
			Args:        []string{"scripts/hygiene-check.sh", "{{TARGET}}"},
			Parser:      "bash-json",
			Description: "Checks .gitignore hygiene, security config presence, and safe repo defaults.",
			Enabled:     true,
		},
	}
}

// LoadSpecs loads custom declarative adapter definitions if configPath exists, otherwise defaults.
func LoadSpecs(configPath string) ([]Spec, error) {
	if configPath == "" {
		return DefaultSpecs(), nil
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultSpecs(), nil
		}
		return nil, err
	}
	var specs []Spec
	if err := json.Unmarshal(data, &specs); err != nil {
		return nil, fmt.Errorf("invalid adapters config %s: %w", configPath, err)
	}
	return specs, nil
}

// CheckAvailability inspects which defensive adapters are installed locally.
func CheckAvailability(specs []Spec) []model.AdapterResult {
	results := make([]model.AdapterResult, 0, len(specs))
	for _, s := range specs {
		installed := isInstalled(s)
		status := "unavailable"
		msg := "Optional tool not installed on PATH"
		if installed {
			status = "ready"
			msg = "Available"
		}
		results = append(results, model.AdapterResult{
			ID:          s.ID,
			Name:        s.Name,
			Kind:        s.Kind,
			Installed:   installed,
			Status:      status,
			Description: s.Description,
			Message:     msg,
		})
	}
	return results
}

func isInstalled(s Spec) bool {
	if s.ID == "bash-hygiene" {
		if len(s.Args) == 0 {
			return false
		}
		if _, err := exec.LookPath("bash"); err != nil {
			return false
		}
		_, err := os.Stat(resolveScript(s.Args[0]))
		return err == nil
	}
	_, err := exec.LookPath(s.Binary)
	return err == nil
}

func resolveScript(rel string) string {
	if filepath.IsAbs(rel) {
		return rel
	}
	if _, err := os.Stat(rel); err == nil {
		return rel
	}
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), "..", rel)
		if _, sErr := os.Stat(candidate); sErr == nil {
			return candidate
		}
	}
	return rel
}

// RunSelected executes enabled, installed adapters via exec.Command (no shell invocation).
func RunSelected(ctx context.Context, specs []Spec, target string, allowIDs map[string]bool) ([]model.Finding, []model.AdapterResult) {
	var allFindings []model.Finding
	var results []model.AdapterResult

	absTarget, err := filepath.Abs(target)
	if err != nil {
		absTarget = target
	}

	for _, s := range specs {
		start := time.Now()
		res := model.AdapterResult{
			ID:          s.ID,
			Name:        s.Name,
			Kind:        s.Kind,
			Description: s.Description,
		}

		if len(allowIDs) > 0 && !allowIDs[s.ID] && !allowIDs["all"] {
			res.Status = "skipped"
			res.Message = "Not selected"
			results = append(results, res)
			continue
		}
		if !s.Enabled && len(allowIDs) == 0 {
			res.Status = "skipped"
			res.Message = "Disabled in config"
			results = append(results, res)
			continue
		}
		if !isInstalled(s) {
			res.Status = "unavailable"
			res.Message = "Optional binary not installed (" + s.Binary + ")"
			results = append(results, res)
			continue
		}

		res.Installed = true
		res.Executed = true

		args := make([]string, len(s.Args))
		for i, a := range s.Args {
			a = strings.ReplaceAll(a, "{{TARGET}}", absTarget)
			if i == 0 && s.ID == "bash-hygiene" {
				a = resolveScript(a)
			}
			args[i] = a
		}

		runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		cmd := exec.CommandContext(runCtx, s.Binary, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		cancel()

		res.DurationMs = time.Since(start).Milliseconds()

		// Many security linters return exit code 1 when findings are detected — parse stdout first.
		parsed, parseErr := parseAdapterOutput(s, stdout.Bytes())
		if len(parsed) > 0 {
			allFindings = append(allFindings, parsed...)
			res.Findings = len(parsed)
			res.Status = "ok"
			res.Message = fmt.Sprintf("%d finding(s) normalized", len(parsed))
		} else if runErr != nil {
			res.Status = "error"
			errMsg := strings.TrimSpace(stderr.String())
			if errMsg == "" {
				errMsg = runErr.Error()
			}
			res.Message = truncate(errMsg, 180)
		} else if parseErr != nil {
			res.Status = "error"
			res.Message = truncate("invalid adapter JSON output: "+parseErr.Error(), 180)
		} else {
			res.Status = "ok"
			res.Message = "0 issues reported"
		}
		results = append(results, res)
	}

	return allFindings, results
}

func parseAdapterOutput(s Spec, raw []byte) ([]model.Finding, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	switch s.Parser {
	case "semgrep-json":
		return parseSemgrep(s.Name, trimmed)
	case "gitleaks-json":
		return parseGitleaks(s.Name, trimmed)
	case "trivy-json":
		return parseTrivy(s.Name, trimmed)
	case "osv-json":
		return parseOSV(s.Name, trimmed)
	case "bash-json":
		var fs []model.Finding
		if err := json.Unmarshal(trimmed, &fs); err != nil {
			return nil, err
		}
		return fs, nil
	case "none", "":
		return nil, nil
	default:
		return nil, fmt.Errorf("unknown parser %q", s.Parser)
	}
}

func parseSemgrep(engine string, raw []byte) ([]model.Finding, error) {
	var payload struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
			} `json:"extra"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	out := make([]model.Finding, 0, len(payload.Results))
	for i, r := range payload.Results {
		sev := model.SeverityLow
		weight := 4
		switch strings.ToUpper(r.Extra.Severity) {
		case "ERROR":
			sev, weight = model.SeverityHigh, 10
		case "WARNING":
			sev, weight = model.SeverityMedium, 6
		}
		out = append(out, model.Finding{
			ID:          fmt.Sprintf("SG-%03d", i+1),
			Severity:    sev,
			Engine:      engine,
			MASVS:       "MASVS-CODE",
			Title:       r.CheckID,
			File:        r.Path,
			Line:        r.Start.Line,
			Summary:     r.Extra.Message,
			Remediation: "Review flagged source line and apply recommended Semgrep secure coding pattern.",
			Weight:      weight,
		})
	}
	return out, nil
}

func parseGitleaks(engine string, raw []byte) ([]model.Finding, error) {
	var leaks []struct {
		RuleID      string `json:"RuleID"`
		Description string `json:"Description"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
	}
	if err := json.Unmarshal(raw, &leaks); err != nil {
		return nil, err
	}
	out := make([]model.Finding, 0, len(leaks))
	for i, l := range leaks {
		out = append(out, model.Finding{
			ID:          fmt.Sprintf("GL-%03d", i+1),
			Severity:    model.SeverityHigh,
			Engine:      engine,
			MASVS:       "MASVS-STORAGE",
			Title:       "Potential secret detected (" + l.RuleID + ")",
			File:        l.File,
			Line:        l.StartLine,
			Summary:     l.Description + " (raw value redacted).",
			Remediation: "Rotate the credential immediately, remove from repository history, and store via CI secrets.",
			Weight:      12,
		})
	}
	return out, nil
}

func trivySeverity(raw string) (string, int) {
	switch strings.ToUpper(raw) {
	case "CRITICAL", "HIGH":
		return model.SeverityHigh, 10
	case "MEDIUM":
		return model.SeverityMedium, 6
	default:
		return model.SeverityLow, 3
	}
}

func parseTrivy(engine string, raw []byte) ([]model.Finding, error) {
	var doc struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID string `json:"VulnerabilityID"`
				PkgName         string `json:"PkgName"`
				FixedVersion    string `json:"FixedVersion"`
				Severity        string `json:"Severity"`
				Title           string `json:"Title"`
			} `json:"Vulnerabilities"`
			Misconfigurations []struct {
				ID          string `json:"ID"`
				Title       string `json:"Title"`
				Description string `json:"Description"`
				Resolution  string `json:"Resolution"`
				Severity    string `json:"Severity"`
				Status      string `json:"Status"`
			} `json:"Misconfigurations"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []model.Finding
	idx := 1
	for _, r := range doc.Results {
		for _, v := range r.Vulnerabilities {
			sev, weight := trivySeverity(v.Severity)
			fix := "Review dependency upgrade options."
			if v.FixedVersion != "" {
				fix = "Upgrade " + v.PkgName + " to version " + v.FixedVersion + " or newer."
			}
			out = append(out, model.Finding{
				ID:          fmt.Sprintf("TV-%03d", idx),
				Severity:    sev,
				Engine:      engine,
				MASVS:       "MASVS-CODE",
				Title:       fmt.Sprintf("%s in %s", v.VulnerabilityID, v.PkgName),
				File:        r.Target,
				Summary:     v.Title,
				Remediation: fix,
				Weight:      weight,
			})
			idx++
		}
		for _, m := range r.Misconfigurations {
			if strings.EqualFold(m.Status, "PASS") {
				continue
			}
			sev, weight := trivySeverity(m.Severity)
			fix := strings.TrimSpace(m.Resolution)
			if fix == "" {
				fix = "Review configuration hardening guidance for " + m.ID + "."
			}
			out = append(out, model.Finding{
				ID:          fmt.Sprintf("TV-MC-%03d", idx),
				Severity:    sev,
				Engine:      engine,
				MASVS:       "MASVS-PLATFORM",
				Title:       fmt.Sprintf("%s: %s", m.ID, m.Title),
				File:        r.Target,
				Summary:     m.Description,
				Remediation: fix,
				Weight:      weight,
			})
			idx++
		}
	}
	return out, nil
}

func parseOSV(engine string, raw []byte) ([]model.Finding, error) {
	var doc struct {
		Results []struct {
			Source struct {
				Path string `json:"path"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID               string `json:"id"`
					Summary          string `json:"summary"`
					DatabaseSpecific struct {
						Severity string `json:"severity"`
					} `json:"database_specific"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []model.Finding
	idx := 1
	for _, r := range doc.Results {
		for _, p := range r.Packages {
			for _, v := range p.Vulnerabilities {
				sev, weight := model.SeverityMedium, 6
				switch strings.ToUpper(v.DatabaseSpecific.Severity) {
				case "CRITICAL", "HIGH":
					sev, weight = model.SeverityHigh, 10
				case "LOW":
					sev, weight = model.SeverityLow, 3
				}
				out = append(out, model.Finding{
					ID:          fmt.Sprintf("OSV-%03d", idx),
					Severity:    sev,
					Engine:      engine,
					MASVS:       "MASVS-CODE",
					Title:       fmt.Sprintf("%s in %s@%s", v.ID, p.Package.Name, p.Package.Version),
					File:        r.Source.Path,
					Summary:     v.Summary,
					Remediation: "Upgrade package to a patched release according to the OSV advisory.",
					Weight:      weight,
				})
				idx++
			}
		}
	}
	return out, nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
