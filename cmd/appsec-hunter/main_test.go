package main

import (
	"reflect"
	"testing"
)

func TestSplitScanArgsDoesNotSwallowPositionalOnBoolFlags(t *testing.T) {
	flags, pos := splitScanArgs([]string{"--no-color", "-unknown-flag", "./my-app", "--format", "json", "--fail-on=high"})
	wantFlags := []string{"--no-color", "-unknown-flag", "--format", "json", "--fail-on=high"}
	wantPos := []string{"./my-app"}
	if !reflect.DeepEqual(flags, wantFlags) {
		t.Fatalf("flags=%v want %v", flags, wantFlags)
	}
	if !reflect.DeepEqual(pos, wantPos) {
		t.Fatalf("pos=%v want %v", pos, wantPos)
	}
}

func TestParseAllowList(t *testing.T) {
	got := parseAllowList(" semgrep , gitleaks, ")
	want := map[string]bool{"semgrep": true, "gitleaks": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got=%v want %v", got, want)
	}
}
