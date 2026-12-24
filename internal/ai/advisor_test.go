package ai

import (
	"strings"
	"testing"
)

func TestRedactPatterns(t *testing.T) {
	in := "api_key=AbCdEfGh123456 Bearer eyJhbGciOiJIUzI1NiJ9.abcdefg AIzaSyDummyTestKeyValue1234567890"
	out := Redact(in)
	for _, secret := range []string{"AbCdEfGh123456", "eyJhbGciOiJIUzI1NiJ9", "AIzaSyDummyTestKeyValue1234567890"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked after Redact: %s", secret, out)
		}
	}
}
