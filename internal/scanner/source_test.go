package scanner

import "testing"

func TestAnalyzeSourceCodeFindings(t *testing.T) {
	sample := `
package com.example.app
import android.util.Log
import java.util.Random
import javax.crypto.spec.SecretKeySpec

class Demo {
    fun bad() {
        Log.d("AUTH", "token=" + secretToken)
        webView.settings.javaScriptEnabled = true
        webView.addJavascriptInterface(Bridge(), "Android")
        webView.settings.allowUniversalAccessFromFileURLs = true
        val c = Cipher.getInstance("AES/ECB/PKCS5Padding")
        val md = MessageDigest.getInstance("MD5")
        val k = SecretKeySpec("supersecretkey12", "AES")
        val r = Random()
        db.rawQuery("SELECT * FROM users WHERE id=" + userId, null)
        // onReceivedSslError:
        handler.proceed()
    }
    fun good() {
        window.setFlags(FLAG_SECURE, FLAG_SECURE)
        val ks = KeyStore.getInstance("AndroidKeyStore")
    }
}
`
	findings := AnalyzeSourceCode("app/src/main/java/Demo.kt", sample)
	want := map[string]bool{
		"MG-020": false, "MG-023-PASS": false, "MG-024": false, "MG-025": false,
		"MG-026": false, "MG-029": false, "MG-030": false, "MG-030-HASH": false,
		"MG-031": false, "MG-032": false, "MG-033-PASS": false,
	}
	for _, f := range findings {
		if _, ok := want[f.ID]; ok {
			want[f.ID] = true
		}
	}
	for id, seen := range want {
		if !seen {
			t.Errorf("expected finding %s, but not found", id)
		}
	}
}
