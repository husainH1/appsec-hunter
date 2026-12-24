package scanner

import "testing"

func TestAnalyzeIOSPlistAndSource(t *testing.T) {
	plist := `<plist><dict>
  <key>NSAllowsArbitraryLoads</key><true/>
  <key>UIFileSharingEnabled</key><true/>
  <key>CFBundleURLSchemes</key><array><string>myapp</string></array>
  <key>get-task-allow</key><true/>
</dict></plist>`
	pf := AnalyzePlist("ios/Info.plist", plist)
	pSeen := map[string]bool{}
	for _, f := range pf {
		pSeen[f.ID] = true
	}
	for _, want := range []string{"IOS-001", "IOS-003", "IOS-004", "IOS-005"} {
		if !pSeen[want] {
			t.Errorf("expected plist finding %s", want)
		}
	}

	swift := `
import Foundation
class Auth {
  let apiKey = "RealSecretValue987654"
  func test() {
    print("token=\(tok)")
    UserDefaults.standard.set(tok, forKey: "session_token")
    let h = CC_MD5(nil, 0, nil)
    let w = UIWebView()
    let ctx = LAContext()
  }
}
`
	sf := AnalyzeIOSSource("ios/Auth.swift", swift)
	sSeen := map[string]bool{}
	for _, f := range sf {
		sSeen[f.ID] = true
	}
	for _, want := range []string{"IOS-006", "IOS-007", "IOS-008", "IOS-009", "IOS-010-PASS", "IOS-011"} {
		if !sSeen[want] {
			t.Errorf("expected swift finding %s", want)
		}
	}
}
