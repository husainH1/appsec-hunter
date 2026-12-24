package checklist

// iOSChecklist follows Appendix B (OWASP MASVS/MASTG iOS App Security Checklist).
var iosChecklist = []ruleDef{
	// Data Storage
	{id: "IOS-STG-01", platform: "ios", category: "Data Storage", masvs: "MASVS-STORAGE", title: "Sensitive keys/data stored in Keychain with strict accessibility class", mode: "hybrid", failIDs: []string{"IOS-008"}, passIDs: []string{"IOS-010-PASS"}, guidance: "Use iOS Keychain (e.g. kSecAttrAccessibleWhenUnlockedThisDeviceOnly) instead of UserDefaults or plaintext plist files."},
	{id: "IOS-STG-02", platform: "ios", category: "Data Storage", masvs: "MASVS-STORAGE", title: "Plist, Core Data, Realm, and cache files free of unencrypted secrets", mode: "hybrid", failIDs: []string{"IOS-008", "IOS-011"}, guidance: "Audit local plists, SQLite/Core Data stores, cookies, and caches to ensure no secrets persist unencrypted."},
	{id: "IOS-STG-03", platform: "ios", category: "Data Storage", masvs: "MASVS-STORAGE", title: "iTunes / Files sharing (UIFileSharingEnabled) disabled unless required", mode: "auto", failIDs: []string{"IOS-003"}, guidance: "Set UIFileSharingEnabled to false in Info.plist when direct Documents exposure is unnecessary."},
	{id: "IOS-STG-04", platform: "ios", category: "Data Storage", masvs: "MASVS-STORAGE", title: "App-switcher snapshots mask sensitive screens", mode: "manual", guidance: "Blur or hide sensitive balances, PII, and auth screens inside applicationWillResignActive / sceneWillResignActive."},

	// Keyboards & Logs
	{id: "IOS-LOG-01", platform: "ios", category: "Keyboards & Logs", masvs: "MASVS-STORAGE", title: "No sensitive data written to NSLog / print / unified logs", mode: "auto", failIDs: []string{"IOS-006"}, guidance: "Strip tokens, passwords, and PII from log statements and guard diagnostic logs behind #if DEBUG."},
	{id: "IOS-LOG-02", platform: "ios", category: "Keyboards & Logs", masvs: "MASVS-STORAGE", title: "Third-party keyboards and autocorrect cache disabled on sensitive fields", mode: "manual", guidance: "Return false for sensitive inputs in shouldAllowExtensionPointIdentifier and disable autocorrection on secret fields."},

	// Backups & Memory
	{id: "IOS-BKP-01", platform: "ios", category: "Backups & Memory", masvs: "MASVS-STORAGE", title: "Sensitive local files excluded from iCloud / local backups", mode: "manual", guidance: "Apply URLResourceValues.isExcludedFromBackup = true to sensitive cached files and review backup-restore behavior."},
	{id: "IOS-BKP-02", platform: "ios", category: "Backups & Memory", masvs: "MASVS-STORAGE", title: "Sensitive secrets cleared from memory promptly after use", mode: "manual", guidance: "Minimize lifetime of plaintext passwords/keys and avoid storing credentials in long-lived global objects."},

	// Cryptography & Local Auth
	{id: "IOS-CRY-01", platform: "ios", category: "Cryptography", masvs: "MASVS-CRYPTO", title: "No hardcoded cryptographic keys or credentials in Swift/Obj-C source", mode: "auto", failIDs: []string{"IOS-011"}, guidance: "Remove embedded keys/passwords and provision ephemeral secrets via authenticated backend sessions."},
	{id: "IOS-CRY-02", platform: "ios", category: "Cryptography", masvs: "MASVS-CRYPTO", title: "No deprecated CommonCrypto algorithms (MD5/SHA-1/DES/3DES/RC4/ECB)", mode: "auto", failIDs: []string{"IOS-007"}, guidance: "Migrate to CryptoKit (AES.GCM, ChaChaPoly, SHA256) or vetted modern algorithms."},
	{id: "IOS-CRY-03", platform: "ios", category: "Cryptography", masvs: "MASVS-AUTH", title: "LocalAuthentication (LAContext) gates a Keychain-protected key", mode: "hybrid", passIDs: []string{"IOS-010-PASS"}, guidance: "Bind biometric prompts to SecAccessControl-protected Keychain items instead of boolean-only callbacks."},

	// IPC & WebViews
	{id: "IOS-PLT-01", platform: "ios", category: "Platform Interaction", masvs: "MASVS-PLATFORM", title: "Custom URL schemes validated and Universal Links preferred", mode: "hybrid", failIDs: []string{"IOS-004"}, guidance: "Validate all CFBundleURLSchemes parameters and prefer Universal Links backed by apple-app-site-association."},
	{id: "IOS-PLT-02", platform: "ios", category: "Platform Interaction", masvs: "MASVS-PLATFORM", title: "UIPasteboard and app extensions reviewed for data exposure", mode: "manual", guidance: "Avoid copying secrets to general pasteboard (or set localOnly/expiration) and audit share/extension entrypoints."},
	{id: "IOS-PLT-03", platform: "ios", category: "Platform Interaction", masvs: "MASVS-PLATFORM", title: "Legacy UIWebView replaced with WKWebView and strict policies", mode: "auto", failIDs: []string{"IOS-009", "IOS-009-WK"}, guidance: "Use WKWebView with HTTPS allowlists, disabled file:// access, and validated WKScriptMessageHandler bridges."},

	// Network Communication
	{id: "IOS-NET-01", platform: "ios", category: "Network Communication", masvs: "MASVS-NETWORK", title: "App Transport Security (ATS) enabled globally in Info.plist", mode: "auto", failIDs: []string{"IOS-001", "IOS-002"}, passIDs: []string{"IOS-001-PASS"}, guidance: "Keep NSAllowsArbitraryLoads and NSAllowsArbitraryLoadsInWebContent set to false."},
	{id: "IOS-NET-02", platform: "ios", category: "Network Communication", masvs: "MASVS-NETWORK", title: "TLS hostname/certificate validation and pinning configured", mode: "manual", guidance: "Verify URLSession delegates do not weaken certificate trust and consider pinning for high-value endpoints."},

	// Resilience & Build
	{id: "IOS-RES-01", platform: "ios", category: "Resilience", masvs: "MASVS-RESILIENCE", title: "Debug entitlement (get-task-allow) disabled in release builds", mode: "auto", failIDs: []string{"IOS-005"}, guidance: "Ensure distribution/App Store provisioning profiles set get-task-allow to false."},
	{id: "IOS-COD-01", platform: "ios", category: "Code Quality & Build", masvs: "MASVS-CODE", title: "Third-party CocoaPods/SPM dependencies checked for CVEs", mode: "manual", guidance: "Audit Package.resolved / Podfile.lock with Trivy or OSV-Scanner and verify any hot-update integrity checks."},
}
