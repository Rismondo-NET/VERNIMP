package notify

import (
	"strings"
	"testing"
	"time"
)

func TestM14SyslogEscaping(t *testing.T) {
	t.Parallel()
	m := Message{ID: "message", Event: "failure", OccurredAt: time.Unix(0, 0), Subject: "Failure | \\",
		Object: &Object{Name: "edge]=\\\""}, Cause: &MessageCause{Severity: "error", Summary: "some=detail\r\nwith \\ and |"},
		URL: "https://console.example.test/#certificates/item"}
	cef, err := syslogMessage(m, "cef", 0)
	if err != nil {
		t.Fatal(err)
	}
	want := "<131>1 1970-01-01T00:00:00Z - VERNIMP - failure - CEF:0|VERNIMP|VERNIMP|1|failure|Failure \\| \\\\|8|msg=some\\=detail\\r\\nwith \\\\ and | cs1Label=Object cs1=edge]\\=\\\\\" cs2Label=Console cs2=https://console.example.test/#certificates/item externalId=message"
	if cef != want {
		t.Fatalf("CEF payload %q, want %q", cef, want)
	}
	rfc, err := syslogMessage(m, "rfc5424", 12345)
	if err != nil {
		t.Fatal(err)
	}
	wantSD := "[vernimp@12345 id=\"message\" severity=\"error\" object=\"edge\\]=\\\\\\\"\" console=\"https://console.example.test/#certificates/item\"]"
	if !strings.Contains(rfc, wantSD) {
		t.Fatalf("RFC 5424 extension %q did not contain %q", rfc, wantSD)
	}
}
