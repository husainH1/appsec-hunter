package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/husainH1/appsec-hunter/internal/adapters"
	"github.com/husainH1/appsec-hunter/internal/ai"
	"github.com/husainH1/appsec-hunter/internal/checklist"
	"github.com/husainH1/appsec-hunter/internal/mcp"
	"github.com/husainH1/appsec-hunter/internal/model"
	"github.com/husainH1/appsec-hunter/internal/pipeline"
	"github.com/husainH1/appsec-hunter/internal/report"
	"github.com/husainH1/appsec-hunter/internal/scanner"
	"github.com/husainH1/appsec-hunter/internal/server"
)

const version = "0.6.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}

	switch os.Args[1] {
	case "scan":
		runScanCmd(os.Args[2:])
	case "serve":
		runServeCmd(os.Args[2:])
	case "doctor":
		runDoctorCmd(os.Args[2:])
	case "adapters":
		runAdaptersCmd(os.Args[2:])
	case "explain":
		runExplainCmd(os.Args[2:])
	case "mcp":
		runMCPCmd(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("appsec-hunter v%s\n", version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Printf(`AppSec Hunter v%s — Unified Android & iOS OWASP MASVS Security Orchestrator

Usage:
  appsec-hunter <command> [flags] [path]

Commands:
  scan      Run static OWASP MASVS checks + optional defensive adapters
  serve     Launch the local loopback-only Web GUI dashboard (127.0.0.1)
  doctor    Verify Go/Bash runtime, adapters, and optional local Ollama status
  adapters  List integrated defensive static analysis adapters
  explain   Ask opt-in AI (local Ollama or env API key) to explain a finding
  mcp       Start the read-only JSON-RPC 2.0 MCP server over stdio
  version   Print version information

Examples:
  appsec-hunter scan ./examples/sample-android-app
  appsec-hunter scan ./my-app --format sarif --out report.sarif --fail-on high
  appsec-hunter serve --project ./examples/sample-android-app --port 8080
  appsec-hunter mcp serve --project ./examples/sample-android-app
`, version)
}

func runScanCmd(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	format := fs.String("format", "table", "Output format: table, json, markdown, sarif, html")
	outPath := fs.String("out", "", "Write output to file instead of stdout")
	adapterList := fs.String("adapters", "", "Comma-separated adapter IDs (default: all enabled)")
	configPath := fs.String("config", "config/adapters.json", "Path to defensive adapters JSON config")
	failOn := fs.String("fail-on", "", "Exit non-zero if findings meet severity (high, medium, low)")
	noColor := fs.Bool("no-color", false, "Disable ANSI colors in table output")
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && a != "--no-color" && a != "-no-color" && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			posArgs = append(posArgs, a)
		}
	}
	_ = fs.Parse(flagArgs)

	target := "."
	if len(posArgs) > 0 {
		target = posArgs[0]
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		fatalf("invalid target path: %v", err)
	}

	specs, err := adapters.LoadSpecs(*configPath)
	if err != nil {
		fatalf("%v", err)
	}
	allow := parseAllowList(*adapterList)

	findings, err := scanner.ScanDirectory(absTarget)
	if err != nil {
		fatalf("scan failed: %v", err)
	}
	extFindings, adapterRes := adapters.RunSelected(context.Background(), specs, absTarget, allow)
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
		Target:           absTarget,
		Timestamp:        time.Now().UTC(),
		Summary:          summary,
		Domains:          domains,
		Adapters:         adapterRes,
		Findings:         findings,
		Checklist:        chkItems,
		ChecklistSummary: chkSum,
	}
	res.Pipeline = pipeline.Build(res)

	var rendered string
	switch strings.ToLower(*format) {
	case "table":
		rendered = report.FormatTable(res, !*noColor && *outPath == "")
	case "json":
		b, err := report.FormatJSON(res)
		if err != nil {
			fatalf("json format failed: %v", err)
		}
		rendered = string(b) + "\n"
	case "md", "markdown":
		rendered = report.FormatMarkdown(res)
	case "sarif":
		b, err := report.FormatSARIF(res)
		if err != nil {
			fatalf("sarif format failed: %v", err)
		}
		rendered = string(b) + "\n"
	case "html":
		rendered = report.FormatHTML(res)
	default:
		fatalf("unsupported format %q (use: table, json, markdown, sarif, html)", *format)
	}

	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil && filepath.Dir(*outPath) != "." {
			fatalf("mkdir failed: %v", err)
		}
		if err := os.WriteFile(*outPath, []byte(rendered), 0o644); err != nil {
			fatalf("write output failed: %v", err)
		}
		fmt.Printf("Report written to %s (Score: %d/100)\n", *outPath, summary.Score)
	} else {
		fmt.Print(rendered)
	}

	if *failOn != "" {
		threshold := model.SeverityRank(strings.ToUpper(*failOn))
		for _, f := range findings {
			if f.Severity != model.SeverityPass && model.SeverityRank(f.Severity) >= threshold {
				os.Exit(1)
			}
		}
	}
}

func runServeCmd(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	project := fs.String("project", ".", "Android source project directory to audit")
	host := fs.String("host", "127.0.0.1", "Bind address (default 127.0.0.1; use 0.0.0.0 only inside Docker)")
	port := fs.Int("port", 8080, "Port to listen on")
	configPath := fs.String("config", "config/adapters.json", "Path to defensive adapters JSON config")
	_ = fs.Parse(args)

	absProject, err := filepath.Abs(*project)
	if err != nil {
		fatalf("invalid project path: %v", err)
	}
	specs, err := adapters.LoadSpecs(*configPath)
	if err != nil {
		fatalf("%v", err)
	}

	srv := server.New(version, absProject, specs)
	fmt.Printf("AppSec Hunter v%s Web GUI running at http://%s:%d\n", version, *host, *port)
	fmt.Printf("Target project: %s\nPress Ctrl+C to stop.\n", absProject)
	if err := srv.ListenAndServe(*host, *port); err != nil {
		fatalf("server failed: %v", err)
	}
}

func runDoctorCmd(args []string) {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	configPath := fs.String("config", "config/adapters.json", "Path to defensive adapters JSON config")
	_ = fs.Parse(args)

	specs, err := adapters.LoadSpecs(*configPath)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("AppSec Hunter v%s — Environment Check\n", version)
	fmt.Printf("  %-22s %s\n", "AppSec Hunter XML Core", "OK (built-in)")
	for _, a := range adapters.CheckAvailability(specs) {
		state := "OPTIONAL (not installed)"
		if a.Installed {
			state = "OK (ready)"
		}
		fmt.Printf("  %-22s %s\n", a.Name, state)
	}
	cfg := ai.DefaultConfigFromEnv()
	fmt.Printf("  %-22s provider=%s model=%s\n", "AI Advisor (opt-in)", cfg.Provider, cfg.Model)
}

func runAdaptersCmd(args []string) {
	fs := flag.NewFlagSet("adapters", flag.ExitOnError)
	configPath := fs.String("config", "config/adapters.json", "Path to defensive adapters JSON config")
	_ = fs.Parse(args)

	specs, err := adapters.LoadSpecs(*configPath)
	if err != nil {
		fatalf("%v", err)
	}
	avail := adapters.CheckAvailability(specs)
	fmt.Printf("%-16s %-18s %-14s %s\n", "ID", "NAME", "STATUS", "DESCRIPTION")
	fmt.Println(strings.Repeat("-", 90))
	for _, a := range avail {
		fmt.Printf("%-16s %-18s %-14s %s\n", a.ID, a.Name, strings.ToUpper(a.Status), a.Description)
	}
}

func runExplainCmd(args []string) {
	fs := flag.NewFlagSet("explain", flag.ExitOnError)
	project := fs.String("project", ".", "Android source project directory")
	provider := fs.String("provider", "", "AI provider: ollama, gemini, openai")
	modelName := fs.String("model", "", "Model name override")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fatalf("usage: appsec-hunter explain <FINDING_ID> [--project dir] [--provider ollama|gemini|openai]")
	}
	id := fs.Arg(0)
	findings, err := scanner.ScanDirectory(*project)
	if err != nil {
		fatalf("scan failed: %v", err)
	}
	var match *model.Finding
	for i := range findings {
		if strings.EqualFold(findings[i].ID, id) {
			f := findings[i]
			match = &f
			break
		}
	}
	if match == nil {
		fatalf("finding ID %q not found in %s", id, *project)
	}
	cfg := ai.DefaultConfigFromEnv()
	if *provider != "" {
		cfg.Provider = *provider
	}
	if *modelName != "" {
		cfg.Model = *modelName
	}
	text, err := ai.Explain(context.Background(), cfg, *match)
	if err != nil {
		fatalf("AI advisor error: %v", err)
	}
	fmt.Println(text)
}

func runMCPCmd(args []string) {
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	project := fs.String("project", ".", "Android source project directory")
	configPath := fs.String("config", "config/adapters.json", "Path to defensive adapters JSON config")
	_ = fs.Parse(args)

	specs, err := adapters.LoadSpecs(*configPath)
	if err != nil {
		fatalf("%v", err)
	}
	if err := mcp.ServeStdio(os.Stdin, os.Stdout, *project, specs); err != nil {
		fatalf("mcp server error: %v", err)
	}
}

func parseAllowList(raw string) map[string]bool {
	m := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			m[p] = true
		}
	}
	return m
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
