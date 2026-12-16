package main

import (
	"os"
	"strings"
	"testing"
)

func TestProfileCommand(t *testing.T) {
	raw, err := os.ReadFile("machine.json")
	if err != nil {
		t.Fatal(err)
	}
	sample := string(raw)
	args := []string{"device.scep.test"}
	run := func(args []string, input string, want int, fragments ...string) {
		t.Helper()
		var out strings.Builder
		got := check(args, strings.NewReader(input), &out)
		if got != want || strings.Contains(out.String(), "do-not-echo") {
			t.Fatalf("exit %d, want %d, or input disclosed", got, want)
		}
		for _, fragment := range fragments {
			if !strings.Contains(out.String(), fragment) {
				t.Errorf("missing reason %q", fragment)
			}
		}
	}
	run(args, sample, 0, "Eligible", "No approval or issuance")
	run([]string{"other.test"}, sample, 1, "common_name:", "dns_names:")
	run(args, strings.NewReplacer(`"scep"`, `"est"`, `"standalone"`, `"intune"`, `"lab"`, `"do-not-echo"`).Replace(sample),
		1, "environment:", "protocol:", "management:")
	run(args, "{}", 1, "identity:", "key_origin:", "authorization:", "AES", "POSTPKIOperation", "SHA-256")
	run(nil, sample, 2, "Usage")
	run(append(args, "do-not-echo"), sample, 2, "Usage")
	for _, invalid := range []string{
		"", "null", sample + "{}", sample + strings.Repeat(" ", maxProfile),
		strings.Replace(sample, "{", `{"challenge":"do-not-echo",`, 1),
		strings.Replace(sample, "{", `{"environment":"production",`, 1),
		strings.Replace(sample, "protocol", "Protocol", 1),
		strings.Replace(sample, `"machine"`, "true", 1),
	} {
		run(args, invalid, 2, "Invalid profile")
	}
}
