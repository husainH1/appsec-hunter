package checklist

import (
	"github.com/husainH1/appsec-hunter/internal/model"
)

type ruleDef struct {
	id       string
	platform string
	category string
	masvs    string
	title    string
	mode     string // auto, hybrid, manual
	failIDs  []string
	passIDs  []string
	guidance string
}

// AndroidChecklist follows the 7-domain OWASP MASVS / MASTG Android security checklist structure.
var androidChecklist = []ruleDef{
	// 1. Data Storage
	{id: "CHK-STG-01", category: "Data Storage", masvs: "MASVS-STORAGE", title: "Android Keystore used for sensitive data/keys instead of custom storage", mode: "hybrid", failIDs: []string{"MG-021", "MG-022"}, passIDs: []string{"MG-033-PASS"}, guidance: "Store cryptographic keys in AndroidKeyStore and use EncryptedSharedPreferences / EncryptedFile for sensitive local values."},
	{id: "CHK-STG-02", category: "Data Storage", masvs: "MASVS-STORAGE", title: "No sensitive data written to application logs", mode: "auto", failIDs: []string{"MG-020"}, guidance: "Audit Log.*/println statements and strip tokens, passwords, OTPs, and PII from release builds."},
	{id: "CHK-STG-03", category: "Data Storage", masvs: "MASVS-STORAGE", title: "No sensitive data shared with third parties beyond necessity", mode: "manual", guidance: "Review analytics, crash-reporting, and third-party SDK payloads to confirm strict data minimization."},
	{id: "CHK-STG-04", category: "Data Storage", masvs: "MASVS-STORAGE", title: "Keyboard cache disabled on sensitive input fields", mode: "manual", guidance: "Verify password, PIN, and OTP inputs use textPassword / numberPassword / textNoSuggestions input types."},
	{id: "CHK-STG-05", category: "Data Storage", masvs: "MASVS-STORAGE", title: "No sensitive data exposed via IPC mechanisms", mode: "hybrid", failIDs: []string{"MG-007"}, guidance: "Confirm exported Services, Providers, Receivers, and Activities do not return unauthenticated sensitive data."},
	{id: "CHK-STG-06", category: "Data Storage", masvs: "MASVS-STORAGE", title: "Passwords/PINs masked in UI and no hardcoded secrets committed", mode: "hybrid", failIDs: []string{"MG-013", "MG-013-PH"}, guidance: "Mask sensitive inputs in UI and keep credentials out of tracked .properties, .env, and source files."},
	{id: "CHK-STG-07", category: "Data Storage", masvs: "MASVS-STORAGE", title: "Backups disabled or strictly scoped with extraction rules", mode: "auto", failIDs: []string{"MG-003"}, passIDs: []string{"MG-003-PASS"}, guidance: "Set android:allowBackup=\"false\" or define explicit dataExtractionRules / fullBackupContent exclusions."},
	{id: "CHK-STG-08", category: "Data Storage", masvs: "MASVS-STORAGE", title: "Sensitive views protected from app-switcher screenshots (FLAG_SECURE)", mode: "hybrid", passIDs: []string{"MG-023-PASS"}, guidance: "Apply WindowManager.LayoutParams.FLAG_SECURE on authentication, banking, and PII screens."},

	// 2. Platform Interaction
	{id: "CHK-PLT-01", category: "Platform Interaction", masvs: "MASVS-PLATFORM", title: "Minimum necessary Android permissions requested", mode: "hybrid", failIDs: []string{"MG-012"}, guidance: "Remove unused permissions and justify sensitive runtime permissions (SMS, contacts, overlays, package install)."},
	{id: "CHK-PLT-02", category: "Platform Interaction", masvs: "MASVS-PLATFORM", title: "External inputs (UI, intents, deep links, SQL) validated and parameterized", mode: "hybrid", failIDs: []string{"MG-029"}, guidance: "Sanitize Intent extras/deep link parameters and use parameterized SQL queries or Room DAOs."},
	{id: "CHK-PLT-03", category: "Platform Interaction", masvs: "MASVS-PLATFORM", title: "Exported components and custom URL schemes guarded by permissions", mode: "auto", failIDs: []string{"MG-007"}, guidance: "Set android:exported=\"false\" for internal components or protect public IPC endpoints with signature permissions."},
	{id: "CHK-PLT-04", category: "Platform Interaction", masvs: "MASVS-PLATFORM", title: "PendingIntents explicitly immutable where mutation is unnecessary", mode: "hybrid", failIDs: []string{"MG-028"}, guidance: "Pass PendingIntent.FLAG_IMMUTABLE explicitly (required on Android 12+)."},
	{id: "CHK-PLT-05", category: "Platform Interaction", masvs: "MASVS-PLATFORM", title: "JavaScript disabled in WebViews unless explicitly required", mode: "hybrid", failIDs: []string{"MG-024"}, guidance: "Keep WebView JavaScript disabled by default; when needed, restrict origins to HTTPS allowlists."},
	{id: "CHK-PLT-06", category: "Platform Interaction", masvs: "MASVS-PLATFORM", title: "WebViews restrict file:// and cross-origin access", mode: "hybrid", failIDs: []string{"MG-026", "MG-026-FILE"}, guidance: "Disable allowFileAccess, allowFileAccessFromFileURLs, and allowUniversalAccessFromFileURLs."},
	{id: "CHK-PLT-07", category: "Platform Interaction", masvs: "MASVS-PLATFORM", title: "WebView native bridges limited strictly to first-party content", mode: "hybrid", failIDs: []string{"MG-025"}, guidance: "Restrict addJavascriptInterface targets to bundled HTTPS first-party origins and validate bridge parameters."},
	{id: "CHK-PLT-08", category: "Platform Interaction", masvs: "MASVS-PLATFORM", title: "Safe serialization APIs used instead of raw ObjectInputStream", mode: "hybrid", failIDs: []string{"MG-027"}, guidance: "Use strict JSON/Protobuf schemas instead of raw Java Serializable deserialization."},

	// 3. Cryptography
	{id: "CHK-CRY-01", category: "Cryptography", masvs: "MASVS-CRYPTO", title: "No hardcoded symmetric keys in source code", mode: "auto", failIDs: []string{"MG-032"}, guidance: "Generate/store keys in Android Keystore or fetch ephemeral keys over authenticated server sessions."},
	{id: "CHK-CRY-02", category: "Cryptography", masvs: "MASVS-CRYPTO", title: "Standard vetted cryptographic libraries used (no custom crypto)", mode: "manual", guidance: "Confirm all encryption, signing, and hashing use AndroidX Security / JCA / Tink instead of homegrown routines."},
	{id: "CHK-CRY-03", category: "Cryptography", masvs: "MASVS-CRYPTO", title: "Modern platform minSdk supports hardware-backed Keystore", mode: "auto", failIDs: []string{"MG-008-MIN"}, guidance: "Evaluate raising minSdk to API 23/24+ for modern runtime permissions and Keystore features."},
	{id: "CHK-CRY-04", category: "Cryptography", masvs: "MASVS-CRYPTO", title: "No deprecated ciphers or hashes (DES, RC4, AES/ECB, MD5, SHA-1)", mode: "auto", failIDs: []string{"MG-030", "MG-030-HASH"}, guidance: "Use AES/GCM/NoPadding for encryption and SHA-256+ (or Argon2/scrypt/PBKDF2) for hashing/KDF."},
	{id: "CHK-CRY-05", category: "Cryptography", masvs: "MASVS-CRYPTO", title: "Cryptographically secure RNG (SecureRandom) used for tokens/nonces", mode: "hybrid", failIDs: []string{"MG-031"}, guidance: "Replace java.util.Random / Math.random in security flows with java.security.SecureRandom."},
	{id: "CHK-CRY-06", category: "Cryptography", masvs: "MASVS-CRYPTO", title: "No cryptographic key reuse across unrelated purposes", mode: "manual", guidance: "Verify separate keys exist for encryption, signing, and integrity operations."},

	// 4. Authentication & Session Management
	{id: "CHK-AUT-01", category: "Auth & Session", masvs: "MASVS-AUTH", title: "Authentication enforced server-side (not client-only checks)", mode: "manual", guidance: "Verify protected APIs validate credentials/tokens on the backend independent of client state."},
	{id: "CHK-AUT-02", category: "Auth & Session", masvs: "MASVS-AUTH", title: "Password policy and rate-limiting/lockout enforced server-side", mode: "manual", guidance: "Confirm backend enforces password strength and exponential backoff on failed logins."},
	{id: "CHK-AUT-03", category: "Auth & Session", masvs: "MASVS-AUTH", title: "Session tokens generated server-side and invalidated on logout", mode: "manual", guidance: "Verify random server-side session IDs, expiration windows, and token revocation on logout."},
	{id: "CHK-AUT-04", category: "Auth & Session", masvs: "MASVS-AUTH", title: "JWT/token signing rejects 'none' and uses strong algorithms", mode: "hybrid", failIDs: []string{"MG-038"}, guidance: "Enforce RS256/ES256/EdDSA allowlists on the server and explicitly reject alg=none."},
	{id: "CHK-AUT-05", category: "Auth & Session", masvs: "MASVS-AUTH", title: "Biometric authentication bound to Keystore CryptoObject", mode: "hybrid", failIDs: []string{"MG-039"}, passIDs: []string{"MG-039-PASS"}, guidance: "Pair BiometricPrompt with a Keystore-protected CryptoObject requiring user authentication."},

	// 5. Network Communication
	{id: "CHK-NET-01", category: "Network Communication", masvs: "MASVS-NETWORK", title: "Cleartext HTTP traffic disabled globally and in base-config", mode: "auto", failIDs: []string{"MG-002", "MG-004"}, passIDs: []string{"MG-002-PASS", "MG-004-PASS"}, guidance: "Set usesCleartextTraffic=\"false\" and cleartextTrafficPermitted=\"false\" in network_security_config.xml."},
	{id: "CHK-NET-02", category: "Network Communication", masvs: "MASVS-NETWORK", title: "Explicit network_security_config.xml referenced in manifest", mode: "auto", failIDs: []string{"MG-006"}, passIDs: []string{"BH-003-PASS"}, guidance: "Reference @xml/network_security_config in AndroidManifest.xml to document TLS defaults."},
	{id: "CHK-NET-03", category: "Network Communication", masvs: "MASVS-NETWORK", title: "TLS certificates and hostnames strictly validated (system CAs only)", mode: "auto", failIDs: []string{"MG-005", "MG-034", "MG-035", "MG-036"}, passIDs: []string{"MG-005-PASS"}, guidance: "Keep only system trust anchors in release base-config, reject custom trust-all TrustManagers, and cancel WebView SSL errors."},
	{id: "CHK-NET-04", category: "Network Communication", masvs: "MASVS-NETWORK", title: "Certificate or public-key pinning configured for high-value APIs", mode: "hybrid", passIDs: []string{"MG-037-PASS"}, guidance: "Evaluate OkHttp CertificatePinner or <pin-set> with backup pins and rotation runbooks."},

	// 6. Code Quality & Build Configuration
	{id: "CHK-COD-01", category: "Code Quality & Build", masvs: "MASVS-CODE", title: "debuggable flag disabled in manifest and release buildType", mode: "auto", failIDs: []string{"MG-001", "MG-009"}, passIDs: []string{"MG-001-PASS"}, guidance: "Remove android:debuggable from the main manifest and ensure release buildTypes keep debuggable false."},
	{id: "CHK-COD-02", category: "Code Quality & Build", masvs: "MASVS-CODE", title: "Modern targetSdk configured for current platform protections", mode: "auto", failIDs: []string{"MG-008"}, passIDs: []string{"MG-008-PASS"}, guidance: "Target the latest supported Android API level (34/35+) and test behavioral changes."},
	{id: "CHK-COD-03", category: "Code Quality & Build", masvs: "MASVS-CODE", title: "Dependencies pinned and audited for known CVEs", mode: "hybrid", failIDs: []string{"MG-011"}, guidance: "Replace dynamic '+' versions with exact versions and scan lockfiles with Trivy / OSV-Scanner."},
	{id: "CHK-COD-04", category: "Code Quality & Build", masvs: "MASVS-CODE", title: "Repo .gitignore excludes secrets, local.properties, and keystores", mode: "auto", failIDs: []string{"BH-001", "BH-002"}, passIDs: []string{"BH-002-PASS"}, guidance: "Ignore .env, local.properties, *.jks, and *.keystore to prevent accidental secret commits."},
	{id: "CHK-COD-05", category: "Code Quality & Build", masvs: "MASVS-CODE", title: "Release signing certificate valid and native debug symbols stripped", mode: "manual", guidance: "Verify APK signature with apksigner verify and confirm release binaries strip debug symbols."},

	// 7. Resilience
	{id: "CHK-RES-01", category: "Resilience", masvs: "MASVS-RESILIENCE", title: "R8 code shrinking / minification enabled for release builds", mode: "auto", failIDs: []string{"MG-010"}, guidance: "Enable minifyEnabled true and shrinkResources true in release buildTypes with tested keep rules."},
	{id: "CHK-RES-02", category: "Resilience", masvs: "MASVS-RESILIENCE", title: "Integrity / tamper / root-risk checks verified server-side", mode: "hybrid", passIDs: []string{"MG-040-PASS"}, guidance: "For high-value apps, combine Play Integrity API attestation verified server-side with secure defaults."},
}

// Evaluate maps scan findings onto the structured Android & iOS security checklists and computes coverage metrics.
func Evaluate(findings []model.Finding) ([]model.ChecklistItem, model.ChecklistSummary) {
	byID := make(map[string]bool, len(findings))
	sevByID := make(map[string]string, len(findings))
	hasAndroid := false
	hasIOS := false
	for _, f := range findings {
		byID[f.ID] = true
		if f.Severity != "" {
			sevByID[f.ID] = f.Severity
		}
		if len(f.ID) >= 3 && f.ID[:3] == "MG-" {
			hasAndroid = true
		}
		if len(f.ID) >= 4 && f.ID[:4] == "IOS-" {
			hasIOS = true
		}
	}

	all := make([]ruleDef, 0, len(androidChecklist)+len(iosChecklist))
	for _, r := range androidChecklist {
		if r.platform == "" {
			r.platform = "android"
		}
		all = append(all, r)
	}
	all = append(all, iosChecklist...)

	items := make([]model.ChecklistItem, 0, len(all))
	var sum model.ChecklistSummary
	sum.Total = len(all)

	for _, r := range all {
		var matchedFail []string
		for _, id := range r.failIDs {
			if byID[id] && sevByID[id] != model.SeverityPass {
				matchedFail = append(matchedFail, id)
			}
		}
		matchedPass := false
		for _, id := range r.passIDs {
			if byID[id] {
				matchedPass = true
				break
			}
		}

		platformScanned := (r.platform == "android" && hasAndroid) || (r.platform == "ios" && hasIOS)
		status := "MANUAL"
		if len(matchedFail) > 0 {
			status = "FAIL"
			sum.Fail++
		} else if matchedPass {
			status = "PASS"
			sum.Pass++
		} else if r.mode == "auto" && platformScanned {
			status = "PASS"
			sum.Pass++
		} else {
			sum.Manual++
		}

		items = append(items, model.ChecklistItem{
			ID:       r.id,
			Platform: r.platform,
			Category: r.category,
			MASVS:    r.masvs,
			Title:    r.title,
			Status:   status,
			Mode:     r.mode,
			Findings: matchedFail,
			Guidance: r.guidance,
		})
	}

	if sum.Total > 0 {
		sum.CoveragePct = ((sum.Pass + sum.Fail) * 100) / sum.Total
	}
	return items, sum
}
