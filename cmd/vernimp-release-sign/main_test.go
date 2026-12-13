package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestCheckEmbeddedCommand(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"check-embedded"}, &out); err != nil {
		t.Fatal(err)
	}
	pins := updates.EmbeddedPins()
	wantMode, wantNotice := "signed\n", ""
	if pins.Publisher == "" && pins.Recovery == "" {
		wantMode = "unsigned\n"
		wantNotice = "unsigned release: no publisher pins compiled in\n"
	}
	if out.String() != wantNotice {
		t.Fatalf("check-embedded output: got %q, want %q", out.String(), wantNotice)
	}
	out.Reset()
	if err := run([]string{"check-embedded", "--mode"}, &out); err != nil || out.String() != wantMode {
		t.Fatalf("check-embedded --mode: got %q, %v, want %q", out.String(), err, wantMode)
	}
	out.Reset()
	if err := run([]string{"check-embedded", "--unknown"}, &out); err == nil || out.Len() != 0 {
		t.Fatalf("check-embedded accepted an unknown flag: %q, %v", out.String(), err)
	}
}

func TestCheckEmbeddedMode(t *testing.T) {
	publisher, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recovery, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, rec := hex.EncodeToString(publisher), hex.EncodeToString(recovery)
	for _, tc := range []struct {
		name, publisher, recovery, want string
	}{
		{name: "both empty", want: "unsigned\n"},
		{name: "publisher only", publisher: pub},
		{name: "recovery only", recovery: rec},
		{name: "invalid pair", publisher: "invalid", recovery: rec},
		{name: "duplicate keys", publisher: pub, recovery: pub},
		{name: "valid pair", publisher: pub, recovery: rec, want: "signed\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := checkEmbedded(updates.Pins{Schema: 1, Publisher: tc.publisher, Recovery: tc.recovery}, true, &out)
			if (tc.want == "" && !errors.Is(err, updates.ErrTrust)) ||
				(tc.want != "" && err != nil) || out.String() != tc.want {
				t.Fatalf("mode = %q, err = %v; want mode %q", out.String(), err, tc.want)
			}
		})
	}
}
