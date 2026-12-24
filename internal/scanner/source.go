package scanner

import (
	"regexp"
	"strings"

	"github.com/husainH1/appsec-hunter/internal/model"
)

var (
	// Data Storage
	sensitiveLogRe = regexp.MustCompile(`(?i)\b(?:Log\.[dvie]|println|System\.out\.print)\s*\([^)]*(?:password|passwd|token|secret|api[_-]?key|auth|bearer|otp|pin|cvv|card)`)
	worldModeRe    = regexp.MustCompile(`\bMODE_WORLD_(?:READABLE|WRITEABLE)\b`)
	plainPrefsRe   = regexp.MustCompile(`(?i)getSharedPreferences\s*\(`)
	encPrefsRe     = regexp.MustCompile(`\bEncryptedSharedPreferences\b`)
	flagSecureRe   = regexp.MustCompile(`\bFLAG_SECURE\b`)

	// Platform / WebView / IPC / SQL
	webViewJSRe         = regexp.MustCompile(`(?i)(?:setJavaScriptEnabled\s*\(\s*true\s*\)|javaScriptEnabled\s*=\s*true)`)
	webViewBridgeRe     = regexp.MustCompile(`\baddJavascriptInterface\s*\(`)
	webViewFileAccessRe = regexp.MustCompile(`(?i)(?:setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)|allowUniversalAccessFromFileURLs\s*=\s*true|setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)|allowFileAccessFromFileURLs\s*=\s*true)`)
	webViewLocalFileRe  = regexp.MustCompile(`(?i)(?:setAllowFileAccess\s*\(\s*true\s*\)|allowFileAccess\s*=\s*true)`)
	objectInputRe       = regexp.MustCompile(`\bObjectInputStream\s*\(`)
	pendingIntentRe     = regexp.MustCompile(`\bPendingIntent\.(?:getActivity|getService|getBroadcast)\s*\(`)
	pendingFlagImmRe    = regexp.MustCompile(`\bFLAG_IMMUTABLE\b`)
	rawSQLConcatRe      = regexp.MustCompile(`(?i)\b(?:rawQuery|execSQL)\s*\([^;\n]*(\+|\$\{)`)

	// Cryptography
	weakCipherRe      = regexp.MustCompile(`(?i)["'](?:DES|DESede|RC4|ARCFOUR|AES/ECB)(?:/[^"']*)?["']`)
	weakHashRe        = regexp.MustCompile(`(?i)MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']\s*\)`)
	javaRandomRe      = regexp.MustCompile(`\bnew\s+Random\s*\(|\bjava\.util\.Random\b`)
	hardcodedKeySpec  = regexp.MustCompile(`(?i)new\s+SecretKeySpec\s*\(\s*["'][^"']{4,}["']|SecretKeySpec\s*\(\s*["'][^"']{4,}["']`)
	androidKeyStoreRe = regexp.MustCompile(`\bAndroidKeyStore\b|\bMasterKey\.Builder\b`)

	// Network & TLS
	emptyTrustMgrRe  = regexp.MustCompile(`(?s)(?:override\s+fun|public\s+void)\s+checkServerTrusted\s*\([^)]*\)\s*\{\s*\}`)
	trustAllHostRe   = regexp.MustCompile(`ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier`)
	sslProceedRe     = regexp.MustCompile(`onReceivedSslError[\s\S]{0,220}handler\.proceed\s*\(`)
	certPinnerRe     = regexp.MustCompile(`\bCertificatePinner\b`)

	// Auth & Resilience
	jwtNoneRe        = regexp.MustCompile(`(?i)["']alg["']\s*[:=]\s*["']none["']|\balgorithm\s*=\s*["']none["']`)
	biometricRe      = regexp.MustCompile(`\bBiometricPrompt\b`)
	cryptoObjectRe   = regexp.MustCompile(`\bCryptoObject\b`)
	resilienceHintRe = regexp.MustCompile(`\b(?:PlayIntegrity|IntegrityManager|SafetyNet|RootBeer|isDeviceRooted|checkSignature)\b`)
)

// AnalyzeSourceCode inspects Kotlin/Java Android source files for defensive OWASP MASVS v2.1 issues.
func AnalyzeSourceCode(relPath, content string) []model.Finding {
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

	// Data Storage
	addOnce(sensitiveLogRe, model.Finding{
		ID:          "MG-020",
		Severity:    model.SeverityMedium,
		MASVS:       "MASVS-STORAGE",
		Title:       "Potential sensitive data logged via Log.*/println",
		Summary:     "Logging credentials, tokens, OTPs, or secrets exposes sensitive data in device logcat.",
		Remediation: "Remove sensitive fields from log statements and guard debug logs behind BuildConfig.DEBUG.",
		Weight:      6,
	})
	addOnce(worldModeRe, model.Finding{
		ID:          "MG-021",
		Severity:    model.SeverityHigh,
		MASVS:       "MASVS-STORAGE",
		Title:       "World-readable or world-writable file mode used",
		Summary:     "MODE_WORLD_READABLE / MODE_WORLD_WRITEABLE allows other apps to access internal files.",
		Remediation: "Replace with MODE_PRIVATE or EncryptedSharedPreferences / EncryptedFile.",
		Weight:      12,
	})
	if plainPrefsRe.MatchString(content) && !encPrefsRe.MatchString(content) {
		addOnce(plainPrefsRe, model.Finding{
			ID:          "MG-022",
			Severity:    model.SeverityLow,
			MASVS:       "MASVS-STORAGE",
			Title:       "Standard SharedPreferences used (verify no secrets stored plaintext)",
			Summary:     "getSharedPreferences stores data unencrypted on disk unless wrapped with EncryptedSharedPreferences.",
			Remediation: "Use AndroidX EncryptedSharedPreferences backed by Android Keystore for tokens or PII.",
			Weight:      2,
		})
	}
	if flagSecureRe.MatchString(content) {
		findings = append(findings, model.Finding{
			ID:          "MG-023-PASS",
			Severity:    model.SeverityPass,
			Engine:      engineName,
			MASVS:       "MASVS-STORAGE",
			Title:       "FLAG_SECURE screenshot protection detected",
			File:        relPath,
			Line:        findLine(content, "FLAG_SECURE"),
			Summary:     "Window FLAG_SECURE helps protect sensitive views from app-switcher thumbnails and screen capture.",
			Remediation: "Verify FLAG_SECURE is applied on all authentication, payment, and PII screens.",
			Weight:      0,
		})
	}

	// Platform Interaction & WebViews
	addOnce(webViewJSRe, model.Finding{
		ID:          "MG-024",
		Severity:    model.SeverityMedium,
		MASVS:       "MASVS-PLATFORM",
		Title:       "WebView enables JavaScript execution",
		Summary:     "Enabled JavaScript widens WebView exposure if untrusted content or external URLs can load.",
		Remediation: "Disable JavaScript when not required, restrict loaded origins to HTTPS allowlists, and sanitize input.",
		Weight:      5,
	})
	addOnce(webViewBridgeRe, model.Finding{
		ID:          "MG-025",
		Severity:    model.SeverityHigh,
		MASVS:       "MASVS-PLATFORM",
		Title:       "WebView exposes native bridge via addJavascriptInterface",
		Summary:     "Exposing Kotlin/Java objects to WebView JavaScript allows script-to-native calls if untrusted pages load.",
		Remediation: "Restrict bridges strictly to app-bundled first-party HTTPS origins and validate all bridge inputs.",
		Weight:      10,
	})
	if webViewFileAccessRe.MatchString(content) {
		addOnce(webViewFileAccessRe, model.Finding{
			ID:          "MG-026",
			Severity:    model.SeverityHigh,
			MASVS:       "MASVS-PLATFORM",
			Title:       "WebView allows file URL universal/cross-origin access",
			Summary:     "allowUniversalAccessFromFileURLs / allowFileAccessFromFileURLs exposes local app files to WebView scripts.",
			Remediation: "Set allowUniversalAccessFromFileURLs = false and allowFileAccessFromFileURLs = false.",
			Weight:      10,
		})
	} else {
		addOnce(webViewLocalFileRe, model.Finding{
			ID:          "MG-026-FILE",
			Severity:    model.SeverityMedium,
			MASVS:       "MASVS-PLATFORM",
			Title:       "WebView allows local file:// access",
			Summary:     "Enabling allowFileAccess exposes local file paths inside the WebView context.",
			Remediation: "Set allowFileAccess = false unless strictly necessary; prefer WebViewAssetLoader.",
			Weight:      4,
		})
	}
	addOnce(objectInputRe, model.Finding{
		ID:          "MG-027",
		Severity:    model.SeverityMedium,
		MASVS:       "MASVS-PLATFORM",
		Title:       "Java ObjectInputStream deserialization detected",
		Summary:     "Unsafe deserialization of untrusted Serializable streams can lead to unexpected object execution.",
		Remediation: "Replace with structured JSON/Protobuf serialization (kotlinx.serialization, Moshi, Gson) with strict schemas.",
		Weight:      6,
	})
	if pendingIntentRe.MatchString(content) && !pendingFlagImmRe.MatchString(content) {
		addOnce(pendingIntentRe, model.Finding{
			ID:          "MG-028",
			Severity:    model.SeverityMedium,
			MASVS:       "MASVS-PLATFORM",
			Title:       "PendingIntent created without explicit FLAG_IMMUTABLE",
			Summary:     "Mutable PendingIntents on older/misconfigured flows risk intent redirection by other apps.",
			Remediation: "Pass PendingIntent.FLAG_IMMUTABLE explicitly (required on Android 12+) unless mutability is required.",
			Weight:      5,
		})
	}
	addOnce(rawSQLConcatRe, model.Finding{
		ID:          "MG-029",
		Severity:    model.SeverityHigh,
		MASVS:       "MASVS-PLATFORM",
		Title:       "Potential raw SQL string concatenation in rawQuery/execSQL",
		Summary:     "Concatenating variables into SQL strings risks SQL injection.",
		Remediation: "Use parameterized queries (selectionArgs) or Room DAO prepared statements.",
		Weight:      10,
	})

	// Cryptography
	addOnce(weakCipherRe, model.Finding{
		ID:          "MG-030",
		Severity:    model.SeverityHigh,
		MASVS:       "MASVS-CRYPTO",
		Title:       "Deprecated or insecure cipher mode detected (DES/RC4/AES-ECB)",
		Summary:     "Legacy ciphers or ECB mode fail to provide semantic security and integrity.",
		Remediation: "Use AES/GCM/NoPadding with random IVs and Android Keystore-managed keys.",
		Weight:      12,
	})
	addOnce(weakHashRe, model.Finding{
		ID:          "MG-030-HASH",
		Severity:    model.SeverityMedium,
		MASVS:       "MASVS-CRYPTO",
		Title:       "Deprecated hash algorithm used (MD5/SHA-1)",
		Summary:     "MD5 and SHA-1 are vulnerable to collision attacks and unsuitable for security decisions.",
		Remediation: "Upgrade to SHA-256/SHA-512 (or Argon2/scrypt/PBKDF2 for passwords).",
		Weight:      6,
	})
	if javaRandomRe.MatchString(content) && !strings.Contains(content, "SecureRandom") {
		addOnce(javaRandomRe, model.Finding{
			ID:          "MG-031",
			Severity:    model.SeverityLow,
			MASVS:       "MASVS-CRYPTO",
			Title:       "Non-cryptographic java.util.Random usage detected",
			Summary:     "java.util.Random is predictable and unsafe for tokens, nonces, OTPs, or keys.",
			Remediation: "Use java.security.SecureRandom for all security-sensitive random values.",
			Weight:      3,
		})
	}
	addOnce(hardcodedKeySpec, model.Finding{
		ID:          "MG-032",
		Severity:    model.SeverityHigh,
		MASVS:       "MASVS-CRYPTO",
		Title:       "Hardcoded literal key passed to SecretKeySpec",
		Summary:     "Embedding static cryptographic keys in source code defeats encryption confidentiality.",
		Remediation: "Generate and store symmetric keys inside Android Keystore or derive them securely server-side.",
		Weight:      12,
	})
	if androidKeyStoreRe.MatchString(content) {
		findings = append(findings, model.Finding{
			ID:          "MG-033-PASS",
			Severity:    model.SeverityPass,
			Engine:      engineName,
			MASVS:       "MASVS-CRYPTO",
			Title:       "Android Keystore / MasterKey usage detected",
			File:        relPath,
			Summary:     "Project references hardware-backed AndroidKeyStore or Jetpack MasterKey.",
			Remediation: "Ensure all sensitive keys and encrypted preferences derive from Keystore.",
			Weight:      0,
		})
	}

	// Network & TLS
	addOnce(emptyTrustMgrRe, model.Finding{
		ID:          "MG-034",
		Severity:    model.SeverityHigh,
		MASVS:       "MASVS-NETWORK",
		Title:       "Custom X509TrustManager may skip certificate validation",
		Summary:     "An empty checkServerTrusted implementation disables TLS certificate chain verification.",
		Remediation: "Remove custom trust-all TrustManagers and rely on system CAs plus network_security_config.xml.",
		Weight:      14,
	})
	addOnce(trustAllHostRe, model.Finding{
		ID:          "MG-035",
		Severity:    model.SeverityHigh,
		MASVS:       "MASVS-NETWORK",
		Title:       "Hostname verification disabled (AllowAllHostnameVerifier)",
		Summary:     "Allowing all hostnames exposes TLS connections to server impersonation.",
		Remediation: "Use default platform HostnameVerifier and ensure server certificates match the target host.",
		Weight:      14,
	})
	addOnce(sslProceedRe, model.Finding{
		ID:          "MG-036",
		Severity:    model.SeverityHigh,
		MASVS:       "MASVS-NETWORK",
		Title:       "WebView onReceivedSslError calls handler.proceed()",
		Summary:     "Ignoring TLS errors in WebView allows unverified certificates on sensitive pages.",
		Remediation: "Call handler.cancel() on SSL errors and display a safe connection error message.",
		Weight:      14,
	})
	if certPinnerRe.MatchString(content) {
		findings = append(findings, model.Finding{
			ID:          "MG-037-PASS",
			Severity:    model.SeverityPass,
			Engine:      engineName,
			MASVS:       "MASVS-NETWORK",
			Title:       "OkHttp CertificatePinner detected",
			File:        relPath,
			Summary:     "Application includes explicit certificate/public-key pinning configuration.",
			Remediation: "Maintain backup pins and rotation procedures before certificates expire.",
			Weight:      0,
		})
	}

	// Auth & Resilience
	addOnce(jwtNoneRe, model.Finding{
		ID:          "MG-038",
		Severity:    model.SeverityHigh,
		MASVS:       "MASVS-AUTH",
		Title:       "Unsigned JWT 'none' algorithm reference detected",
		Summary:     "Accepting unsigned JWT tokens breaks authentication integrity.",
		Remediation: "Enforce explicit signed algorithms (RS256/ES256/EdDSA) server-side and reject 'none'.",
		Weight:      12,
	})
	if biometricRe.MatchString(content) {
		if cryptoObjectRe.MatchString(content) {
			findings = append(findings, model.Finding{
				ID:          "MG-039-PASS",
				Severity:    model.SeverityPass,
				Engine:      engineName,
				MASVS:       "MASVS-AUTH",
				Title:       "BiometricPrompt paired with CryptoObject",
				File:        relPath,
				Summary:     "Biometric authentication appears bound to a cryptographic operation.",
				Remediation: "Ensure keys require setUserAuthenticationRequired(true) in Keystore.",
				Weight:      0,
			})
		} else {
			addOnce(biometricRe, model.Finding{
				ID:          "MG-039",
				Severity:    model.SeverityInfo,
				MASVS:       "MASVS-AUTH",
				Title:       "BiometricPrompt detected without CryptoObject in this file",
				Summary:     "Event-only biometric callbacks without Keystore CryptoObject binding are weaker against logic errors.",
				Remediation: "Bind BiometricPrompt.authenticate() to a Keystore-backed CryptoObject for high-value actions.",
				Weight:      2,
			})
		}
	}
	if resilienceHintRe.MatchString(content) {
		findings = append(findings, model.Finding{
			ID:          "MG-040-PASS",
			Severity:    model.SeverityPass,
			Engine:      engineName,
			MASVS:       "MASVS-RESILIENCE",
			Title:       "Integrity / root-check resilience signal detected",
			File:        relPath,
			Summary:     "Project references integrity verification (Play Integrity / SafetyNet / RootBeer / signature check).",
			Remediation: "Verify attestation tokens server-side and treat client checks as defense-in-depth.",
			Weight:      0,
		})
	}

	return findings
}

func lineAtOffset(content string, offset int) int {
	if offset <= 0 || offset > len(content) {
		return 1
	}
	return strings.Count(content[:offset], "\n") + 1
}
