package server

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os/exec"
	"sort"
	"sync"
	"time"

	"github.com/husainH1/appsec-hunter/internal/adapters"
	"github.com/husainH1/appsec-hunter/internal/ai"
	"github.com/husainH1/appsec-hunter/internal/checklist"
	"github.com/husainH1/appsec-hunter/internal/model"
	"github.com/husainH1/appsec-hunter/internal/report"
	"github.com/husainH1/appsec-hunter/internal/scanner"
)

//go:embed static/index.html
var staticFS embed.FS

// Server serves the loopback-only AppSec Hunter Web GUI and REST API.
type Server struct {
	mu      sync.RWMutex
	version string
	target  string
	specs   []adapters.Spec
	last    model.ScanResult
}

// New creates a new Web GUI Server bound to the given project directory.
func New(version, target string, specs []adapters.Spec) *Server {
	s := &Server{version: version, target: target, specs: specs}
	s.runScan(context.Background(), nil)
	return s
}

func (s *Server) runScan(ctx context.Context, allowIDs map[string]bool) model.ScanResult {
	return s.scanDir(ctx, s.target, s.target, allowIDs)
}

func (s *Server) scanDir(ctx context.Context, dir, displayTarget string, allowIDs map[string]bool) model.ScanResult {
	findings, _ := scanner.ScanDirectory(dir)
	extFindings, adapterRes := adapters.RunSelected(ctx, s.specs, dir, allowIDs)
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
		Version:          s.version,
		Target:           displayTarget,
		Timestamp:        time.Now().UTC(),
		Summary:          summary,
		Domains:          domains,
		Adapters:         adapterRes,
		Findings:         findings,
		Checklist:        chkItems,
		ChecklistSummary: chkSum,
	}
	s.mu.Lock()
	s.last = res
	s.mu.Unlock()
	return res
}

// Handler returns the HTTP mux for the Web GUI and API endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("/", http.FileServer(http.FS(sub)))

	mux.HandleFunc("/api/results", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		res := s.last
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var req struct {
			Adapters []string `json:"adapters"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		allow := map[string]bool{}
		for _, id := range req.Adapters {
			allow[id] = true
		}
		res := s.runScan(r.Context(), allow)
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("/api/upload", s.handleUpload)

	mux.HandleFunc("/api/adapters", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, adapters.CheckAvailability(s.specs))
	})

	mux.HandleFunc("/api/mobile-lab", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, checkMobileLabTools())
	})

	mux.HandleFunc("/api/check-snippet", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var req struct {
			Kind    string `json:"kind"`
			Content string `json:"content"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		var findings []model.Finding
		switch req.Kind {
		case "manifest":
			findings = scanner.AnalyzeManifest("pasted/AndroidManifest.xml", []byte(req.Content))
		case "network":
			findings = scanner.AnalyzeNetworkConfig("pasted/network_security_config.xml", []byte(req.Content))
		case "gradle":
			findings = scanner.AnalyzeGradle("pasted/build.gradle", req.Content)
		case "plist":
			findings = scanner.AnalyzePlist("pasted/Info.plist", req.Content)
		case "swift":
			findings = scanner.AnalyzeIOSSource("pasted/App.swift", req.Content)
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind must be manifest, network, gradle, plist, or swift"})
			return
		}
		summary, _ := model.ComputeSummary(findings)
		writeJSON(w, http.StatusOK, map[string]any{"summary": summary, "findings": findings})
	})

	mux.HandleFunc("/api/ai/explain", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var req struct {
			FindingID string `json:"finding_id"`
			Provider  string `json:"provider"`
			Model     string `json:"model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		s.mu.RLock()
		var targetFinding *model.Finding
		for i := range s.last.Findings {
			if s.last.Findings[i].ID == req.FindingID {
				f := s.last.Findings[i]
				targetFinding = &f
				break
			}
		}
		s.mu.RUnlock()
		if targetFinding == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "finding not found"})
			return
		}
		cfg := ai.DefaultConfigFromEnv()
		if req.Provider != "" {
			cfg.Provider = req.Provider
		}
		if req.Model != "" {
			cfg.Model = req.Model
		}
		text, err := ai.Explain(r.Context(), cfg, *targetFinding)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"explanation": text, "provider": cfg.Provider, "model": cfg.Model})
	})

	mux.HandleFunc("/api/export/", func(w http.ResponseWriter, r *http.Request) {
		fmtName := r.URL.Path[len("/api/export/"):]
		s.mu.RLock()
		res := s.last
		s.mu.RUnlock()
		switch fmtName {
		case "json":
			b, _ := report.FormatJSON(res)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(b)
		case "md":
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			_, _ = w.Write([]byte(report.FormatMarkdown(res)))
		case "sarif":
			b, _ := report.FormatSARIF(res)
			w.Header().Set("Content-Type", "application/sarif+json")
			_, _ = w.Write(b)
		case "html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(report.FormatHTML(res)))
		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown export format"})
		}
	})

	return mux
}

// ListenAndServe binds to host:port (defaults strictly to 127.0.0.1 for local security).
func (s *Server) ListenAndServe(host string, port int) error {
	if host == "" {
		host = "127.0.0.1"
	}
	addr := fmt.Sprintf("%s:%d", host, port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type mobileLabTool struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Installed   bool   `json:"installed"`
	Path        string `json:"path,omitempty"`
}

func checkMobileLabTools() []mobileLabTool {
	catalog := []mobileLabTool{
		{Name: "adb", Category: "Device & Shell", Description: "Android Debug Bridge for USB & wireless device connections."},
		{Name: "apktool", Category: "APK & Static", Description: "Decode and inspect APK resources, manifests, and smali structure."},
		{Name: "jadx", Category: "APK & Static", Description: "Decompile DEX/APK bytecode into readable Java/Kotlin source."},
		{Name: "aapt", Category: "APK & Static", Description: "Inspect APK package metadata, permissions, and resource tables."},
		{Name: "apksigner", Category: "APK & Static", Description: "Verify APK v1–v4 digital signatures and signing certificates."},
		{Name: "zipalign", Category: "APK & Static", Description: "Check APK archive alignment for Android runtime safety."},
		{Name: "frida", Category: "Dynamic & Runtime", Description: "Dynamic instrumentation toolkit for authorized runtime inspection."},
		{Name: "objection", Category: "Dynamic & Runtime", Description: "Runtime mobile exploration toolkit powered by Frida."},
		{Name: "drozer", Category: "Dynamic & Runtime", Description: "Android IPC & exported component security assessment framework."},
		{Name: "fridadownloader", Category: "Dynamic & Runtime", Description: "Helper utility to fetch matching frida-server binaries."},
	}
	for i := range catalog {
		if p, err := exec.LookPath(catalog[i].Name); err == nil {
			catalog[i].Installed = true
			catalog[i].Path = p
		}
	}
	return catalog
}
