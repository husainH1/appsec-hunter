package scanner

import (
	"bytes"
	"encoding/xml"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/husainH1/appsec-hunter/internal/model"
)

const engineName = "AppSec Hunter"

var sensitivePermissions = map[string]string{
	"android.permission.READ_SMS":                  "Accesses SMS messages — verify strict user-facing necessity and Play policy compliance.",
	"android.permission.RECEIVE_SMS":               "Intercepts incoming SMS — ensure minimal scope and consider SMS Retriever API.",
	"android.permission.WRITE_EXTERNAL_STORAGE":    "Legacy broad storage access — prefer scoped storage on modern Android versions.",
	"android.permission.READ_CONTACTS":             "Reads user contacts — confirm explicit runtime permission rationale.",
	"android.permission.REQUEST_INSTALL_PACKAGES":  "Allows requesting APK installs — restrict strictly to legitimate updater flows.",
	"android.permission.SYSTEM_ALERT_WINDOW":       "Can draw overlays over other apps — verify clear user need and consent.",
}

var (
	targetSDKRe      = regexp.MustCompile(`targetSdk(?:Version)?\s*=?\s*(\d+)`)
	minSDKRe         = regexp.MustCompile(`minSdk(?:Version)?\s*=?\s*(\d+)`)
	dynamicDepRe     = regexp.MustCompile(`(?:implementation|api|compileOnly|runtimeOnly)\s*\(?['"]([^'"]+:\d+\.\+)['"]\)?`)
	releaseBlockRe   = regexp.MustCompile(`(?s)release\s*\{([^}]*)\}`)
	debuggableTrueRe = regexp.MustCompile(`(?i)(?:is)?debuggable\s*=?\s*true`)
	minifyFalseRe    = regexp.MustCompile(`(?i)(?:is)?minifyEnabled\s*=?\s*false`)
	secretAssignRe   = regexp.MustCompile(`(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password)\s*[:=]\s*["']?([A-Za-z0-9_\-]{12,})["']?`)
	placeholderRe    = regexp.MustCompile(`(?i)(example|placeholder|changeme|your[_-]|dummy|sample|replace_me|todo|xxxx)`)
)

// ScanDirectory runs all built-in defensive static checks against an Android source project.
func ScanDirectory(root string) ([]model.Finding, error) {
	var findings []model.Finding
	skipDirs := map[string]bool{
		".git": true, "build": true, ".gradle": true, "node_modules": true, ".idea": true,
	}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		base := strings.ToLower(d.Name())

		switch {
		case base == "androidmanifest.xml":
			data, rErr := os.ReadFile(path)
			if rErr == nil {
				findings = append(findings, AnalyzeManifest(rel, data)...)
			}
		case base == "network_security_config.xml":
			data, rErr := os.ReadFile(path)
			if rErr == nil {
				findings = append(findings, AnalyzeNetworkConfig(rel, data)...)
			}
		case base == "build.gradle" || base == "build.gradle.kts":
			data, rErr := os.ReadFile(path)
			if rErr == nil {
				findings = append(findings, AnalyzeGradle(rel, string(data))...)
			}
		case base == "gradle.properties" || base == "local.properties" || strings.HasSuffix(base, ".properties") || base == ".env":
			data, rErr := os.ReadFile(path)
			if rErr == nil {
				findings = append(findings, AnalyzeSecretsText(rel, string(data))...)
			}
		case strings.HasSuffix(base, ".kt") || strings.HasSuffix(base, ".java"):
			data, rErr := os.ReadFile(path)
			if rErr == nil {
				findings = append(findings, AnalyzeSourceCode(rel, string(data))...)
			}
		case base == "info.plist" || strings.HasSuffix(base, ".entitlements"):
			data, rErr := os.ReadFile(path)
			if rErr == nil {
				findings = append(findings, AnalyzePlist(rel, string(data))...)
			}
		case strings.HasSuffix(base, ".swift") || strings.HasSuffix(base, ".m"):
			data, rErr := os.ReadFile(path)
			if rErr == nil {
				findings = append(findings, AnalyzeIOSSource(rel, string(data))...)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := model.SeverityRank(findings[i].Severity), model.SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return findings[i].ID < findings[j].ID
	})
	return findings, nil
}

// AnalyzeManifest inspects AndroidManifest.xml content for OWASP MASVS hardening flags.
func AnalyzeManifest(relPath string, data []byte) []model.Finding {
	var findings []model.Finding
	dec := xml.NewDecoder(bytes.NewReader(data))

	hasApp := false
	debuggable := ""
	allowBackup := ""
	usesCleartext := ""
	hasNetSecConfig := false
	hasDataExtraction := false
	var exportedNoPerm []string
	var perms []string

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			findings = append(findings, model.Finding{
				ID:          "MG-XML-ERR",
				Severity:    model.SeverityInfo,
				Engine:      engineName,
				MASVS:       "MASVS-CODE",
				Title:       "Malformed AndroidManifest.xml could not be fully parsed",
				File:        relPath,
				Summary:     err.Error(),
				Remediation: "Ensure AndroidManifest.xml is well-formed XML.",
				Weight:      0,
			})
			return findings
		}

		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		attrs := attrMap(se.Attr)
		switch se.Name.Local {
		case "application":
			hasApp = true
			debuggable = attrs["debuggable"]
			allowBackup = attrs["allowBackup"]
			usesCleartext = attrs["usesCleartextTraffic"]
			hasNetSecConfig = attrs["networkSecurityConfig"] != ""
			hasDataExtraction = attrs["dataExtractionRules"] != "" || attrs["fullBackupContent"] != ""
		case "uses-permission":
			if name := attrs["name"]; name != "" {
				perms = append(perms, name)
			}
		case "activity", "service", "receiver", "provider":
			if strings.EqualFold(attrs["exported"], "true") && attrs["permission"] == "" {
				name := attrs["name"]
				if name != "" && !strings.Contains(strings.ToLower(name), "mainactivity") {
					exportedNoPerm = append(exportedNoPerm, se.Name.Local+":"+name)
				}
			}
		}
	}

	if !hasApp {
		return findings
	}

	if strings.EqualFold(debuggable, "true") {
		findings = append(findings, model.Finding{
			ID:           "MG-001",
			Severity:     model.SeverityHigh,
			Engine:       engineName,
			MASVS:        "MASVS-RESILIENCE",
			Title:        "Debuggable flag enabled in AndroidManifest.xml",
			File:         relPath,
			Line:         findLine(string(data), `android:debuggable="true"`),
			Summary:      "android:debuggable=\"true\" allows runtime debugging if shipped in a release build.",
			Current:      `- android:debuggable="true"`,
			Recommended:  `+ <!-- Remove from main manifest; let Gradle manage debuggable per buildType -->`,
			Remediation:  "Remove android:debuggable from the main manifest and verify release buildTypes disable debugging.",
			Weight:       14,
			ReferenceURL: "https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-4/",
		})
	} else {
		findings = append(findings, model.Finding{
			ID:          "MG-001-PASS",
			Severity:    model.SeverityPass,
			Engine:      engineName,
			MASVS:       "MASVS-RESILIENCE",
			Title:       "Manifest does not force debuggable mode",
			File:        relPath,
			Summary:     "android:debuggable is either absent or explicitly set to false.",
			Remediation: "Keep release builds non-debuggable via Gradle buildTypes.",
			Weight:      0,
		})
	}

	if strings.EqualFold(usesCleartext, "true") {
		findings = append(findings, model.Finding{
			ID:           "MG-002",
			Severity:     model.SeverityHigh,
			Engine:       engineName,
			MASVS:        "MASVS-NETWORK",
			Title:        "Cleartext HTTP traffic globally allowed",
			File:         relPath,
			Line:         findLine(string(data), `android:usesCleartextTraffic="true"`),
			Summary:      "android:usesCleartextTraffic=\"true\" permits unencrypted HTTP requests across all domains.",
			Current:      `- android:usesCleartextTraffic="true"`,
			Recommended:  "+ android:usesCleartextTraffic=\"false\"\n+ android:networkSecurityConfig=\"@xml/network_security_config\"",
			Remediation:  "Disable cleartext traffic globally and enforce HTTPS with network_security_config.xml.",
			Weight:       14,
			ReferenceURL: "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/",
		})
	} else {
		findings = append(findings, model.Finding{
			ID:          "MG-002-PASS",
			Severity:    model.SeverityPass,
			Engine:      engineName,
			MASVS:       "MASVS-NETWORK",
			Title:       "Global cleartext traffic is not enabled in manifest",
			File:        relPath,
			Summary:     "usesCleartextTraffic is disabled or left at secure platform defaults.",
			Remediation: "Continue enforcing HTTPS across all production domains.",
			Weight:      0,
		})
	}

	if strings.EqualFold(allowBackup, "true") && !hasDataExtraction {
		findings = append(findings, model.Finding{
			ID:           "MG-003",
			Severity:     model.SeverityMedium,
			Engine:       engineName,
			MASVS:        "MASVS-STORAGE",
			Title:        "Auto-backup enabled without data extraction rules",
			File:         relPath,
			Line:         findLine(string(data), `android:allowBackup="true"`),
			Summary:      "android:allowBackup=\"true\" without dataExtractionRules or fullBackupContent may back up sensitive app files.",
			Current:      `- android:allowBackup="true"`,
			Recommended:  "+ android:allowBackup=\"false\"\n+ android:dataExtractionRules=\"@xml/data_extraction_rules\"",
			Remediation:  "Set allowBackup=\"false\" for sensitive apps or define strict exclude rules.",
			Weight:       8,
			ReferenceURL: "https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-2/",
		})
	} else {
		findings = append(findings, model.Finding{
			ID:          "MG-003-PASS",
			Severity:    model.SeverityPass,
			Engine:      engineName,
			MASVS:       "MASVS-STORAGE",
			Title:       "Backup configuration disabled or scoped with rules",
			File:        relPath,
			Summary:     "allowBackup is false or accompanied by explicit extraction/backup rules.",
			Remediation: "Periodically review excluded paths as storage features evolve.",
			Weight:      0,
		})
	}

	if !hasNetSecConfig {
		findings = append(findings, model.Finding{
			ID:           "MG-006",
			Severity:     model.SeverityMedium,
			Engine:       engineName,
			MASVS:        "MASVS-NETWORK",
			Title:        "No networkSecurityConfig referenced in manifest",
			File:         relPath,
			Summary:      "Defining an explicit network_security_config.xml makes TLS and trust-anchor posture auditable across API levels.",
			Recommended:  `+ android:networkSecurityConfig="@xml/network_security_config"`,
			Remediation:  "Add res/xml/network_security_config.xml with cleartextTrafficPermitted=\"false\" and system trust anchors.",
			Weight:       6,
			ReferenceURL: "https://developer.android.com/privacy-and-security/security-config",
		})
	}

	if len(exportedNoPerm) > 0 {
		findings = append(findings, model.Finding{
			ID:          "MG-007",
			Severity:    model.SeverityLow,
			Engine:      engineName,
			MASVS:       "MASVS-PLATFORM",
			Title:       "Exported non-launcher component(s) without explicit permission",
			File:        relPath,
			Summary:     "Review whether these components need external access: " + strings.Join(exportedNoPerm, ", "),
			Current:     `- android:exported="true"`,
			Recommended: `+ android:exported="false" <!-- or guard with a signature permission -->`,
			Remediation: "Set android:exported=\"false\" for internal components or protect public IPC endpoints with explicit permissions.",
			Weight:      4,
		})
	}

	for _, p := range perms {
		if note, ok := sensitivePermissions[p]; ok {
			short := strings.TrimPrefix(p, "android.permission.")
			findings = append(findings, model.Finding{
				ID:          "MG-012",
				Severity:    model.SeverityMedium,
				Engine:      engineName,
				MASVS:       "MASVS-PLATFORM",
				Title:       "Sensitive permission declared: " + short,
				File:        relPath,
				Line:        findLine(string(data), p),
				Summary:     note,
				Current:     `<uses-permission android:name="` + p + `" />`,
				Remediation: "Apply least-privilege: remove unused permissions or document justification and runtime consent flow.",
				Weight:      4,
			})
		}
	}

	return findings
}

// AnalyzeNetworkConfig inspects network_security_config.xml for release TLS hardening.
func AnalyzeNetworkConfig(relPath string, data []byte) []model.Finding {
	var findings []model.Finding
	raw := string(data)
	baseRe := regexp.MustCompile(`(?s)<base-config([^>]*)>(.*?)</base-config>`)
	m := baseRe.FindStringSubmatch(raw)
	if len(m) == 0 {
		findings = append(findings, model.Finding{
			ID:          "MG-004-INFO",
			Severity:    model.SeverityInfo,
			Engine:      engineName,
			MASVS:       "MASVS-NETWORK",
			Title:       "No explicit <base-config> in network_security_config.xml",
			File:        relPath,
			Summary:     "Adding an explicit <base-config cleartextTrafficPermitted=\"false\"> documents secure defaults clearly.",
			Remediation: "Define <base-config cleartextTrafficPermitted=\"false\"> trusting only system CAs.",
			Weight:      2,
		})
		return findings
	}

	baseAttrs := m[1]
	baseBody := m[2]

	if strings.Contains(strings.ToLower(baseAttrs), `cleartexttrafficpermitted="true"`) {
		findings = append(findings, model.Finding{
			ID:          "MG-004",
			Severity:    model.SeverityHigh,
			Engine:      engineName,
			MASVS:       "MASVS-NETWORK",
			Title:       "base-config explicitly allows cleartext HTTP traffic",
			File:        relPath,
			Line:        findLine(raw, "cleartextTrafficPermitted"),
			Summary:     "The default release base-config permits unencrypted HTTP connections.",
			Current:     `- <base-config cleartextTrafficPermitted="true">`,
			Recommended: `+ <base-config cleartextTrafficPermitted="false">`,
			Remediation: "Set cleartextTrafficPermitted=\"false\" on <base-config> and scope dev exceptions strictly to <debug-overrides>.",
			Weight:      12,
		})
	} else {
		findings = append(findings, model.Finding{
			ID:          "MG-004-PASS",
			Severity:    model.SeverityPass,
			Engine:      engineName,
			MASVS:       "MASVS-NETWORK",
			Title:       "base-config restricts cleartext HTTP traffic",
			File:        relPath,
			Summary:     "cleartextTrafficPermitted is not set to true in release base-config.",
			Remediation: "Maintain strict HTTPS defaults across production domains.",
			Weight:      0,
		})
	}

	if strings.Contains(strings.ToLower(baseBody), `src="user"`) {
		findings = append(findings, model.Finding{
			ID:          "MG-005",
			Severity:    model.SeverityHigh,
			Engine:      engineName,
			MASVS:       "MASVS-NETWORK",
			Title:       "User-added CAs trusted inside release base-config",
			File:        relPath,
			Line:        findLine(raw, `src="user"`),
			Summary:     "Trusting user-installed CAs in release builds weakens TLS trust boundaries on user devices.",
			Current:     `- <certificates src="user" />`,
			Recommended: "+ <!-- Move user trust-anchors inside <debug-overrides> only -->",
			Remediation: "Keep only <certificates src=\"system\" /> in <base-config> and isolate dev CAs under <debug-overrides>.",
			Weight:      12,
		})
	} else {
		findings = append(findings, model.Finding{
			ID:          "MG-005-PASS",
			Severity:    model.SeverityPass,
			Engine:      engineName,
			MASVS:       "MASVS-NETWORK",
			Title:       "Release trust anchors restricted to system CAs",
			File:        relPath,
			Summary:     "User-added certificates are excluded from the release base-config.",
			Remediation: "Keep dev CA configuration isolated inside <debug-overrides>.",
			Weight:      0,
		})
	}

	return findings
}

// AnalyzeGradle inspects build.gradle(.kts) for SDK targeting, release flags, and unpinned dependencies.
func AnalyzeGradle(relPath, content string) []model.Finding {
	var findings []model.Finding

	if m := targetSDKRe.FindStringSubmatch(content); len(m) == 2 {
		if ver, err := strconv.Atoi(m[1]); err == nil && ver < 34 {
			findings = append(findings, model.Finding{
				ID:          "MG-008",
				Severity:    model.SeverityMedium,
				Engine:      engineName,
				MASVS:       "MASVS-CODE",
				Title:       "Outdated targetSdk configured (" + m[1] + ")",
				File:        relPath,
				Line:        findLine(content, m[0]),
				Summary:     "Older targetSdk values miss modern Android platform protections and stricter export defaults.",
				Current:     "- " + strings.TrimSpace(m[0]),
				Recommended: "+ targetSdk 35",
				Remediation: "Upgrade targetSdk to a currently supported API level and verify behavior changes.",
				Weight:      8,
			})
		} else if err == nil {
			findings = append(findings, model.Finding{
				ID:          "MG-008-PASS",
				Severity:    model.SeverityPass,
				Engine:      engineName,
				MASVS:       "MASVS-CODE",
				Title:       "Modern targetSdk configured (" + m[1] + ")",
				File:        relPath,
				Summary:     "targetSdk is aligned with recent Android security defaults.",
				Remediation: "Keep targetSdk updated alongside annual Android releases.",
				Weight:      0,
			})
		}
	}

	if m := minSDKRe.FindStringSubmatch(content); len(m) == 2 {
		if ver, err := strconv.Atoi(m[1]); err == nil && ver < 23 {
			findings = append(findings, model.Finding{
				ID:          "MG-008-MIN",
				Severity:    model.SeverityLow,
				Engine:      engineName,
				MASVS:       "MASVS-CRYPTO",
				Title:       "Legacy minSdk configured (" + m[1] + ")",
				File:        relPath,
				Line:        findLine(content, m[0]),
				Summary:     "API levels below 23 lack runtime permissions and modern hardware-backed keystore features.",
				Remediation: "Evaluate raising minSdk to 24+ if business requirements permit.",
				Weight:      3,
			})
		}
	}

	if rm := releaseBlockRe.FindStringSubmatch(content); len(rm) == 2 {
		block := rm[1]
		if debuggableTrueRe.MatchString(block) {
			findings = append(findings, model.Finding{
				ID:          "MG-009",
				Severity:    model.SeverityHigh,
				Engine:      engineName,
				MASVS:       "MASVS-RESILIENCE",
				Title:       "Release buildType enables debuggable mode",
				File:        relPath,
				Line:        findLine(content, "debuggable"),
				Summary:     "Shipping release builds with debuggable enabled weakens runtime isolation.",
				Current:     `- debuggable true`,
				Recommended: `+ debuggable false`,
				Remediation: "Set debuggable false (or isDebuggable = false) in the release buildType.",
				Weight:      14,
			})
		}
		if minifyFalseRe.MatchString(block) {
			findings = append(findings, model.Finding{
				ID:          "MG-010",
				Severity:    model.SeverityLow,
				Engine:      engineName,
				MASVS:       "MASVS-RESILIENCE",
				Title:       "Code shrinking / R8 minification disabled for release",
				File:        relPath,
				Line:        findLine(content, "minifyEnabled"),
				Summary:     "Enabling R8 shrinking reduces unused attack surface and improves release optimization.",
				Current:     `- minifyEnabled false`,
				Recommended: "+ minifyEnabled true\n+ shrinkResources true",
				Remediation: "Enable R8 minification with proper ProGuard keep rules in release builds.",
				Weight:      4,
			})
		}
	}

	deps := dynamicDepRe.FindAllStringSubmatch(content, -1)
	if len(deps) > 0 {
		var list []string
		for _, d := range deps {
			list = append(list, d[1])
		}
		findings = append(findings, model.Finding{
			ID:          "MG-011",
			Severity:    model.SeverityInfo,
			Engine:      engineName,
			MASVS:       "MASVS-CODE",
			Title:       "Dynamic '+' dependency version(s) found",
			File:        relPath,
			Summary:     "Unpinned versions hurt build reproducibility: " + strings.Join(list, ", "),
			Recommended: `+ Pin exact semantic versions (e.g., 4.12.0) and use Dependabot/Renovate.`,
			Remediation: "Replace '+' version wildcards with pinned versions and verify dependency checksums.",
			Weight:      2,
		})
	}

	return findings
}

// AnalyzeSecretsText performs lightweight redacted secret hygiene checks on properties/env files.
func AnalyzeSecretsText(relPath, content string) []model.Finding {
	var findings []model.Finding
	lines := strings.Split(content, "\n")
	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := secretAssignRe.FindStringSubmatch(trimmed)
		if len(m) != 3 {
			continue
		}
		key := m[1]
		val := m[2]
		if placeholderRe.MatchString(val) {
			findings = append(findings, model.Finding{
				ID:          "MG-013-PH",
				Severity:    model.SeverityInfo,
				Engine:      engineName,
				MASVS:       "MASVS-STORAGE",
				Title:       "Placeholder credential entry in config file",
				File:        relPath,
				Line:        idx + 1,
				Summary:     "Key '" + key + "' appears to hold a placeholder value — keep real values outside version control.",
				Current:     key + "=[REDACTED]",
				Remediation: "Store real credentials in environment variables, CI secrets, or gitignored local.properties.",
				Weight:      1,
			})
			continue
		}
		findings = append(findings, model.Finding{
			ID:          "MG-013",
			Severity:    model.SeverityMedium,
			Engine:      engineName,
			MASVS:       "MASVS-STORAGE",
			Title:       "Potential hardcoded credential in config file",
			File:        relPath,
			Line:        idx + 1,
			Summary:     "Key '" + key + "' assigns a non-placeholder value directly inside a tracked config file (value redacted).",
			Current:     key + "=[REDACTED]",
			Recommended: "+ Load from environment variable or CI secret store at build time.",
			Remediation: "Rotate the credential if real, remove it from git history, and inject it via CI/local env vars.",
			Weight:      8,
		})
	}
	return findings
}

func attrMap(attrs []xml.Attr) map[string]string {
	m := make(map[string]string, len(attrs))
	for _, a := range attrs {
		m[a.Name.Local] = a.Value
	}
	return m
}

func findLine(content, needle string) int {
	lines := strings.Split(content, "\n")
	for i, l := range lines {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	return 0
}
