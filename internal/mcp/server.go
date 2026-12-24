package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/husainH1/appsec-hunter/internal/adapters"
	"github.com/husainH1/appsec-hunter/internal/model"
	"github.com/husainH1/appsec-hunter/internal/scanner"
)

var masvsGuidance = map[string]string{
	"MASVS-STORAGE":    "Avoid sensitive data in backups, logs, or tracked config files. Disable allowBackup or define strict dataExtractionRules.",
	"MASVS-CRYPTO":     "Use modern platform cryptographic APIs and Android Keystore hardware-backed keys where supported.",
	"MASVS-AUTH":       "Enforce authentication and session validation server-side; bind biometrics to Keystore CryptoObject keys.",
	"MASVS-NETWORK":    "Enforce HTTPS globally with cleartextTrafficPermitted=\"false\" and keep user trust-anchors out of release base-config.",
	"MASVS-PLATFORM":   "Keep internal components non-exported (android:exported=\"false\") and apply least-privilege permissions.",
	"MASVS-CODE":       "Target supported Android/iOS API levels, pin dependency versions, and run static analyzers in CI.",
	"MASVS-RESILIENCE": "Ensure release builds keep debuggable disabled and enable R8 minification/shrinking.",
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  any    `json:"result,omitempty"`
	Error   any    `json:"error,omitempty"`
}

// ServeStdio runs a read-only JSON-RPC 2.0 MCP server over stdin/stdout.
func ServeStdio(in io.Reader, out io.Writer, projectRoot string, specs []adapters.Spec) error {
	absRoot, err := filepath.Abs(projectRoot)
	if err != nil {
		absRoot = projectRoot
	}
	br := bufio.NewScanner(in)
	br.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)

	for br.Scan() {
		line := strings.TrimSpace(br.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      nil,
				Error:   map[string]any{"code": -32700, "message": "parse error"},
			})
			continue
		}
		if req.Method == "notifications/initialized" {
			continue
		}
		resp := HandleRequest(req, absRoot, specs)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return br.Err()
}

// HandleRequest processes a single MCP JSON-RPC request (exported for testing).
func HandleRequest(req rpcRequest, absRoot string, specs []adapters.Spec) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]string{"name": "appsec-hunter", "version": "0.6.0"},
				"capabilities":    map[string]any{"tools": map[string]bool{}},
			},
		}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": toolDefinitions(),
			},
		}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: map[string]any{"code": -32602, "message": "invalid params"}}
		}
		text, isErr := callTool(p.Name, p.Arguments, absRoot, specs)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"isError": isErr,
				"content": []map[string]string{{"type": "text", "text": text}},
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   map[string]any{"code": -32601, "message": "method not found: " + req.Method},
		}
	}
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "scan_project",
			"description": "Read-only static OWASP MASVS configuration audit of the configured Android source project.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
			"annotations": map[string]bool{"readOnlyHint": true},
		},
		{
			"name":        "audit_manifest",
			"description": "Parse and audit an AndroidManifest.xml file inside the project root.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"path": map[string]string{"type": "string", "description": "Relative path to AndroidManifest.xml"}},
				"required":   []string{"path"},
			},
			"annotations": map[string]bool{"readOnlyHint": true},
		},
		{
			"name":        "check_network_config",
			"description": "Validate network_security_config.xml release TLS defaults inside the project root.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"path": map[string]string{"type": "string", "description": "Relative path to network_security_config.xml"}},
				"required":   []string{"path"},
			},
			"annotations": map[string]bool{"readOnlyHint": true},
		},
		{
			"name":        "check_gradle_hardening",
			"description": "Inspect build.gradle or build.gradle.kts for SDK targeting, release flags, and unpinned dependencies.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"path": map[string]string{"type": "string", "description": "Relative path to build.gradle(.kts)"}},
				"required":   []string{"path"},
			},
			"annotations": map[string]bool{"readOnlyHint": true},
		},
		{
			"name":        "explain_masvs_control",
			"description": "Return defensive remediation guidance for an OWASP MASVS control category.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"control": map[string]string{"type": "string", "description": "e.g., MASVS-NETWORK"}},
				"required":   []string{"control"},
			},
			"annotations": map[string]bool{"readOnlyHint": true},
		},
		{
			"name":        "list_adapters",
			"description": "List registered defensive static analysis adapters and local availability.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
			"annotations": map[string]bool{"readOnlyHint": true},
		},
	}
}

func safeJoin(root, rel string) (string, error) {
	clean := filepath.Clean(rel)
	if filepath.IsAbs(clean) {
		return "", fmt.Errorf("path must be relative to project root")
	}
	full := filepath.Join(root, clean)
	check, err := filepath.Rel(root, full)
	if err != nil || check == ".." || strings.HasPrefix(check, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes project root")
	}
	realRoot, rErr := filepath.EvalSymlinks(root)
	realFull, fErr := filepath.EvalSymlinks(full)
	if rErr == nil && fErr == nil {
		realRel, relErr := filepath.Rel(realRoot, realFull)
		if relErr != nil || realRel == ".." || strings.HasPrefix(realRel, ".."+string(os.PathSeparator)) {
			return "", fmt.Errorf("symlink escapes project root")
		}
	}
	return full, nil
}

func callTool(name string, args map[string]any, absRoot string, specs []adapters.Spec) (string, bool) {
	toJSON := func(v any) (string, bool) {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err.Error(), true
		}
		return string(b), false
	}

	switch name {
	case "scan_project":
		findings, err := scanner.ScanDirectory(absRoot)
		if err != nil {
			return err.Error(), true
		}
		summary, domains := model.ComputeSummary(findings)
		return toJSON(map[string]any{"summary": summary, "domains": domains, "findings": findings})
	case "audit_manifest":
		rel, _ := args["path"].(string)
		full, err := safeJoin(absRoot, rel)
		if err != nil {
			return err.Error(), true
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return err.Error(), true
		}
		return toJSON(scanner.AnalyzeManifest(rel, data))
	case "check_network_config":
		rel, _ := args["path"].(string)
		full, err := safeJoin(absRoot, rel)
		if err != nil {
			return err.Error(), true
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return err.Error(), true
		}
		return toJSON(scanner.AnalyzeNetworkConfig(rel, data))
	case "check_gradle_hardening":
		rel, _ := args["path"].(string)
		full, err := safeJoin(absRoot, rel)
		if err != nil {
			return err.Error(), true
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return err.Error(), true
		}
		return toJSON(scanner.AnalyzeGradle(rel, string(data)))
	case "explain_masvs_control":
		ctrl, _ := args["control"].(string)
		ctrl = strings.ToUpper(strings.TrimSpace(ctrl))
		for k, v := range masvsGuidance {
			if strings.HasPrefix(ctrl, k) {
				return toJSON(map[string]string{"control": k, "guidance": v})
			}
		}
		return "Unknown MASVS control. Try: MASVS-NETWORK, MASVS-STORAGE, MASVS-PLATFORM, MASVS-CODE, MASVS-RESILIENCE, MASVS-CRYPTO.", false
	case "list_adapters":
		return toJSON(adapters.CheckAvailability(specs))
	default:
		return "unknown tool: " + name, true
	}
}
