package agent

import "testing"

func TestAgentRequestLink(t *testing.T) {
	status := Status{ConsoleURL: "https://console.example.test:8443/", Hostname: "srv-01.example.test"}
	if link, err := RequestURL(status); err != nil || link != "https://console.example.test:8443/#requests?host=srv-01.example.test" {
		t.Fatalf("unexpected request link %q %v", link, err)
	}
	for _, s := range []Status{
		{ConsoleURL: "https://console.example.test/#requests", Hostname: "host"},
		{ConsoleURL: "http://console.example.test", Hostname: "host"},
		{ConsoleURL: status.ConsoleURL, Hostname: "host&consumer=another"},
		{ConsoleURL: status.ConsoleURL},
		{Hostname: "host"},
	} {
		if link, err := RequestURL(s); err == nil || link != "" {
			t.Fatal("unsafe or missing selection hint produced a request link")
		}
	}
}
