package scanner

import (
	"testing"

	"github.com/husainH1/appsec-hunter/internal/model"
)

func TestAnalyzeManifestFlagsIssues(t *testing.T) {
	xmlData := []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android">
		<application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
			<activity android:name=".AdminActivity" android:exported="true" />
		</application>
	</manifest>`)

	findings := AnalyzeManifest("AndroidManifest.xml", xmlData)
	seen := map[string]string{}
	for _, f := range findings {
		seen[f.ID] = f.Severity
	}
	if seen["MG-001"] != model.SeverityHigh {
		t.Fatalf("expected MG-001 HIGH, got %q", seen["MG-001"])
	}
	if seen["MG-002"] != model.SeverityHigh {
		t.Fatalf("expected MG-002 HIGH, got %q", seen["MG-002"])
	}
	if seen["MG-003"] != model.SeverityMedium {
		t.Fatalf("expected MG-003 MEDIUM, got %q", seen["MG-003"])
	}
	if seen["MG-007"] != model.SeverityLow {
		t.Fatalf("expected MG-007 LOW, got %q", seen["MG-007"])
	}
}

func TestAnalyzeNetworkConfig(t *testing.T) {
	xmlData := []byte(`<network-security-config>
		<base-config cleartextTrafficPermitted="true">
			<trust-anchors><certificates src="user" /></trust-anchors>
		</base-config>
	</network-security-config>`)
	findings := AnalyzeNetworkConfig("network_security_config.xml", xmlData)
	seen := map[string]string{}
	for _, f := range findings {
		seen[f.ID] = f.Severity
	}
	if seen["MG-004"] != model.SeverityHigh || seen["MG-005"] != model.SeverityHigh {
		t.Fatalf("expected MG-004 and MG-005 HIGH, got %+v", seen)
	}
}

func TestAnalyzeGradleAndSecrets(t *testing.T) {
	gradle := `android { defaultConfig { minSdk 21; targetSdk 30 } buildTypes { release { debuggable true; minifyEnabled false } } } dependencies { implementation 'com.squareup.okhttp3:okhttp:4.+' }`
	findings := AnalyzeGradle("app/build.gradle", gradle)
	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.ID] = true
	}
	for _, want := range []string{"MG-008", "MG-009", "MG-010", "MG-011"} {
		if !seen[want] {
			t.Fatalf("expected finding %s, got %+v", want, findings)
		}
	}

	sec := AnalyzeSecretsText("gradle.properties", `API_KEY="superSecretRealTokenValue12345"`)
	if len(sec) != 1 || sec[0].Severity != model.SeverityMedium {
		t.Fatalf("expected redacted medium secret finding, got %+v", sec)
	}
	if sec[0].Current != "API_KEY=[REDACTED]" {
		t.Fatalf("expected secret value to be redacted, got %q", sec[0].Current)
	}
}
