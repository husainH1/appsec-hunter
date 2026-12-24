package adapters

import "testing"

func TestIsInstalledEmptyArgsAndTrivyMisconfig(t *testing.T) {
	if isInstalled(Spec{ID: "bash-hygiene", Binary: "bash", Args: nil}) {
		t.Fatal("expected false when bash-hygiene has empty Args")
	}

	raw := []byte(`{"Results":[{"Target":"Dockerfile","Misconfigurations":[{"ID":"DS002","Title":"Root user","Message":"Container runs as root","Resolution":"Add USER","Severity":"HIGH"}]}]}`)
	fs := parseTrivy("Trivy FS", raw)
	if len(fs) != 1 || fs[0].ID != "TVM-001" || fs[0].Severity != "HIGH" {
		t.Fatalf("expected 1 HIGH misconfig TVM-001, got %+v", fs)
	}
}
