package scanner

import (
	"regexp"
	"strings"

	"github.com/husainH1/appsec-hunter/internal/model"
)

var (
	// Info.plist & Entitlements checks
	plistArbitraryLoadsRe    = regexp.MustCompile(`(?is)<key>\s*NSAllowsArbitraryLoads\s*</key>\s*<true\s*/>`)
	plistWebArbitraryLoadsRe = regexp.MustCompile(`(?is)<key>\s*NSAllowsArbitraryLoadsInWebContent\s*</key>\s*<true\s*/>`)
	plistFileSharingRe       = regexp.MustCompile(`(?is)<key>\s*UIFileSharingEnabled\s*</key>\s*<true\s*/>`)
	plistURLSchemesRe        = regexp.MustCompile(`(?is)<key>\s*CFBundleURLSchemes\s*</key>`)
	plistGetTaskAllowRe      = regexp.MustCompile(`(?is)<key>\s*get-task-allow\s*</key>\s*<true\s*/>`)

	// Swift / Objective-C defensive checks
	iosSensitiveLogRe  = regexp.MustCompile(`(?i)\b(?:NSLog|print|debugPrint)\s*\([^)]*(?:password|passwd|token|secret|api[_-]?key|auth|bearer|otp|pin|cvv|card)`)
	iosWeakCryptoRe    = regexp.MustCompile(`\b(?:CC_MD5|CC_SHA1|kCCAlgorithmDES|kCCAlgorithm3DES|kCCAlgorithmRC4|kCCOptionECBMode)\b`)
	iosUserDefaultsRe  = regexp.MustCompile(`(?i)(?:UserDefaults|NSUserDefaults)[^\n;]*(?:password|passwd|token|secret|api[_-]?key|auth|pin|session)`)
	iosUIWebViewRe     = regexp.MustCompile(`\bUIWebView\b`)
	iosWebViewJSRe     = regexp.MustCompile(`javaScriptEnabled\s*=\s*true|allowsFileAccessFromFileURLs`)
	iosKeychainPassRe  = regexp.MustCompile(`\b(?:SecItemAdd|SecAccessControlCreateWithFlags|kSecAttrAccessibleWhenUnlockedThisDeviceOnly)\b`)
	iosLocalAuthRe     = regexp.MustCompile(`\bLAContext\b`)
	iosHardcodedSecRe  = regexp.MustCompile(`(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password)\s*[:=]\s*@?["']([A-Za-z0-9_\-]{12,})["']`)
	iosATSDisableKeyRe = regexp.MustCompile(`(?i)NSAllowsArbitraryLoads`)
)

// AnalyzePlist inspects iOS Info.plist and .entitlements XML files for OWASP MASVS misconfigurations.
func AnalyzePlist(relPath, content string) []model.Finding {
	var findings []model.Finding
	addOnce := func(re *regexp.Regexp, f model.Finding) {
		loc := re.FindStringIndex(content)
		if loc == nil {
			return
		}
		f.File = relPath
		f.Engine = engineName
		f.Line = lineAtOffset(content, loc[0])
		findings = append(findings, f)
	}

	if plistArbitraryLoadsRe.MatchString(content) {
		addOnce(plistArbitraryLoadsRe, model.Finding{
			ID:          "IOS-001",
			Severity:    model.SeverityHigh,
			MASVS:       "MASVS-NETWORK",
			Title:       "App Transport Security (ATS) globally disabled in Info.plist",
			Summary:     "NSAllowsArbitraryLoads=true permits unencrypted HTTP connections across all domains.",
			Current:     "- <key>NSAllowsArbitraryLoads</key><true/>",
			Recommended: "+ <key>NSAllowsArbitraryLoads</key><false/>",
			Remediation: "Enable ATS globally and scope any legacy exceptions strictly to specific NSExceptionDomains.",
			Weight:      14,
		})
	} else if strings.HasSuffix(strings.ToLower(relPath), "info.plist") && !iosATSDisableKeyRe.MatchString(content) {
		findings = append(findings, model.Finding{
			ID:          "IOS-001-PASS",
			Severity:    model.SeverityPass,
			Engine:      engineName,
			MASVS:       "MASVS-NETWORK",
			Title:       "ATS secure defaults preserved in Info.plist",
			File:        relPath,
			Summary:     "NSAllowsArbitraryLoads is not enabled globally.",
			Remediation: "Continue enforcing HTTPS across all iOS endpoints.",
			Weight:      0,
		})
	}

	addOnce(plistWebArbitraryLoadsRe, model.Finding{
		ID:          "IOS-002",
		Severity:    model.SeverityMedium,
		MASVS:       "MASVS-NETWORK",
		Title:       "ATS disabled for WebView content (NSAllowsArbitraryLoadsInWebContent)",
		Summary:     "Permitting arbitrary HTTP loads inside WKWebView weakens TLS guarantees.",
		Remediation: "Set NSAllowsArbitraryLoadsInWebContent to false and load only HTTPS origins.",
		Weight:      6,
	})
	addOnce(plistFileSharingRe, model.Finding{
		ID:          "IOS-003",
		Severity:    model.SeverityLow,
		MASVS:       "MASVS-STORAGE",
		Title:       "iTunes / Files app document sharing enabled (UIFileSharingEnabled)",
		Summary:     "Exposes the app Documents directory directly to users and desktop sync tools.",
		Remediation: "Disable UIFileSharingEnabled unless user-facing document export is explicitly required.",
		Weight:      3,
	})
	addOnce(plistURLSchemesRe, model.Finding{
		ID:          "IOS-004",
		Severity:    model.SeverityInfo,
		MASVS:       "MASVS-PLATFORM",
		Title:       "Custom URL scheme registered (CFBundleURLSchemes)",
		Summary:     "Custom URL schemes can be invoked by any app on the device and require strict validation.",
		Remediation: "Prefer Universal Links with apple-app-site-association and sanitize all URL parameters.",
		Weight:      2,
	})
	addOnce(plistGetTaskAllowRe, model.Finding{
		ID:          "IOS-005",
		Severity:    model.SeverityMedium,
		MASVS:       "MASVS-RESILIENCE",
		Title:       "Debugging entitlement enabled (get-task-allow=true)",
		Summary:     "get-task-allow permits debugger attachment if shipped in a distribution build.",
		Remediation: "Ensure release/App Store provisioning profiles set get-task-allow to false.",
		Weight:      8,
	})

	return findings
}

// AnalyzeIOSSource inspects Swift and Objective-C source files for defensive OWASP MASVS issues.
func AnalyzeIOSSource(relPath, content string) []model.Finding {
	var findings []model.Finding
	addOnce := func(re *regexp.Regexp, f model.Finding) {
		loc := re.FindStringIndex(content)
		if loc == nil {
			return
		}
		f.File = relPath
		f.Engine = engineName
		f.Line = lineAtOffset(content, loc[0])
		findings = append(findings, f)
	}

	addOnce(iosSensitiveLogRe, model.Finding{
		ID:          "IOS-006",
		Severity:    model.SeverityMedium,
		MASVS:       "MASVS-STORAGE",
		Title:       "Potential sensitive data written to NSLog/print",
		Summary:     "Logging tokens, passwords, OTPs, or secrets exposes sensitive data in device/unified logs.",
		Remediation: "Remove sensitive values from logs and guard diagnostic logging behind #if DEBUG.",
		Weight:      6,
	})
	addOnce(iosWeakCryptoRe, model.Finding{
		ID:          "IOS-007",
		Severity:    model.SeverityHigh,
		MASVS:       "MASVS-CRYPTO",
		Title:       "Deprecated/weak CommonCrypto algorithm detected (MD5/SHA1/DES/RC4/ECB)",
		Summary:     "Legacy hashes and cipher modes fail modern cryptographic security requirements.",
		Remediation: "Use CryptoKit (AES.GCM / ChaChaPoly / SHA256) or CommonCrypto AES-GCM/SHA-256+.",
		Weight:      12,
	})
	addOnce(iosUserDefaultsRe, model.Finding{
		ID:          "IOS-008",
		Severity:    model.SeverityMedium,
		MASVS:       "MASVS-STORAGE",
		Title:       "Potential sensitive key stored in UserDefaults (unencrypted plist)",
		Summary:     "UserDefaults writes values in plaintext inside the app Preferences plist.",
		Remediation: "Store tokens, passwords, and session keys in the iOS Keychain with strict accessibility classes.",
		Weight:      7,
	})
	addOnce(iosUIWebViewRe, model.Finding{
		ID:          "IOS-009",
		Severity:    model.SeverityMedium,
		MASVS:       "MASVS-PLATFORM",
		Title:       "Deprecated UIWebView API referenced",
		Summary:     "UIWebView is deprecated and lacks WKWebView process isolation and modern security controls.",
		Remediation: "Migrate all web content views to WKWebView with strict navigation policies.",
		Weight:      6,
	})
	if !iosUIWebViewRe.MatchString(content) {
		addOnce(iosWebViewJSRe, model.Finding{
			ID:          "IOS-009-WK",
			Severity:    model.SeverityInfo,
			MASVS:       "MASVS-PLATFORM",
			Title:       "WebView JavaScript or file-access option configured",
			Summary:     "Ensure WebViews restrict script execution and file:// origins to trusted first-party content.",
			Remediation: "Prefer HTTPS allowlists and WKContentRuleList / WKScriptMessageHandler validation.",
			Weight:      2,
		})
	}
	if iosKeychainPassRe.MatchString(content) || iosLocalAuthRe.MatchString(content) {
		findings = append(findings, model.Finding{
			ID:          "IOS-010-PASS",
			Severity:    model.SeverityPass,
			Engine:      engineName,
			MASVS:       "MASVS-STORAGE",
			Title:       "iOS Keychain / LocalAuthentication usage detected",
			File:        relPath,
			Summary:     "Source references Keychain protection APIs or LAContext local authentication.",
			Remediation: "Confirm accessibility classes (e.g., WhenUnlockedThisDeviceOnly) fit your threat model.",
			Weight:      0,
		})
	}
	if m := iosHardcodedSecRe.FindStringSubmatchIndex(content); len(m) >= 4 {
		val := content[m[2]:m[3]]
		if !placeholderRe.MatchString(val) {
			findings = append(findings, model.Finding{
				ID:          "IOS-011",
				Severity:    model.SeverityHigh,
				Engine:      engineName,
				MASVS:       "MASVS-STORAGE",
				Title:       "Potential hardcoded secret/credential in Swift/Obj-C source",
				File:        relPath,
				Line:        lineAtOffset(content, m[0]),
				Summary:     "A non-placeholder literal value is assigned to a secret-like variable (value redacted).",
				Current:     "secret=[REDACTED]",
				Remediation: "Remove hardcoded secrets, rotate if real, and load via backend/runtime token exchange.",
				Weight:      10,
			})
		}
	}

	return findings
}
