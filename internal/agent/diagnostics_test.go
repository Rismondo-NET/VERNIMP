package agent

import (
	"strings"
	"testing"
)

func TestLocalDiagnosticsLinksBindingsAndRejectsOtherOutput(t *testing.T) {
	fp := strings.Repeat("a", 64)
	raw := strings.ReplaceAll(`{"certificates":[{"fingerprint":"fp","not_after":"2030-01-02T03:04:05Z","details":{"friendly_name":"Gateway","common_name":"web.example.test","dns_names":["a.example.test"],"more_dns_names":true}}],"bindings":[],"discovery":{"coverage":{"personal_store":"read","rdgw":"partial"},"uses":[{"provider":"rdgw","place":"HTTPS 443","fingerprint":"fp","shared":true},{"provider":"iis","place":"Web","fingerprint":""}],"services":[{"service":"sql_server","state":"partial","uses":[{"place":"Instance MSSQLSERVER","fingerprint":"fp","not_after":"2030-01-02T03:04:05Z"},{"place":"Instance OLD","note":"missing"}]},{"service":"nps","state":"read","uses":[{"place":"Network policy B_ro _ Gast","policy":"Büro & Gast","fingerprint":"fp"},{"place":"Policy B_ro","policy":"Büro","manual":"form","note":"missing"}]}]}}`, `"fp"`, `"`+fp+`"`)
	result, err := localReport([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Gateway", "Used by", "HTTPS 443", "web.example.test", "a.example.test", "partial list", "certificate [1] (shared)", "partial", "no leaf identified", fp,
		"Other services with certificates (2)", `"Instance MSSQLSERVER"  certificate [1]  expires 2030-01-02T03:04:05Z`, `"Instance OLD"  no leaf identified "missing"`, `"Network policy Büro & Gast"  certificate [1]`, `"Policy Büro"  no leaf`} {
		if !strings.Contains(result, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, s := range []string{"", "PowerShell error", "{}", raw + raw, strings.Replace(raw, `"details":`, `"private":"unexpected","details":`, 1), strings.Replace(raw, `"bindings":[]`, `"bindings":[{}]`, 1)} {
		if report, err := localReport([]byte(s)); err == nil || report != "" {
			t.Fatal("untrusted output was printed")
		}
	}
	var buf diagnosticBuffer
	if _, err := buf.Write(make([]byte, inventoryLimit+1)); err == nil || buf.buf.Len() != 0 {
		t.Fatal("oversized output accepted")
	}
}
