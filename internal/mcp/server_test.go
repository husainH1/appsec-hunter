package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/husainH1/appsec-hunter/internal/adapters"
)

func TestHandleRequestInitializeAndTools(t *testing.T) {
	specs := adapters.DefaultSpecs()

	initResp := HandleRequest(rpcRequest{JSONRPC: "2.0", ID: 1, Method: "initialize"}, t.TempDir(), specs)
	if initResp.Error != nil {
		t.Fatalf("unexpected error on initialize: %+v", initResp.Error)
	}

	listResp := HandleRequest(rpcRequest{JSONRPC: "2.0", ID: 2, Method: "tools/list"}, t.TempDir(), specs)
	if listResp.Error != nil {
		t.Fatalf("unexpected error on tools/list: %+v", listResp.Error)
	}

	// Verify path traversal is blocked
	params, _ := json.Marshal(map[string]any{
		"name":      "audit_manifest",
		"arguments": map[string]any{"path": "../../etc/passwd"},
	})
	callResp := HandleRequest(rpcRequest{JSONRPC: "2.0", ID: 3, Method: "tools/call", Params: params}, t.TempDir(), specs)
	b, _ := json.Marshal(callResp.Result)
	if !strings.Contains(string(b), "escapes project root") {
		t.Fatalf("expected path traversal rejection, got %s", string(b))
	}
}
