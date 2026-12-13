// Package secretcheck checks that diagnostics do not disclose test canaries.
package secretcheck

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func Formats[T any](t *testing.T, value T, canary string) {
	t.Helper()
	for _, v := range []any{value, &value} {
		for _, verb := range []string{"%s", "%q", "%v", "%+v", "%#v", "%x", "%X", "%d", "%T"} {
			check(t, verb, fmt.Sprintf(verb, v), canary)
		}
		var output bytes.Buffer
		slog.New(slog.NewTextHandler(&output, nil)).Info("diagnostic", "value", v)
		check(t, "slog text", output.String(), canary)
	}
}

func check(t *testing.T, format, output, canary string) {
	t.Helper()
	decimal := strings.Trim(fmt.Sprint([]byte(canary)), "[]")
	hex := fmt.Sprintf("%#v", []byte(canary))
	hex = strings.TrimSuffix(strings.TrimPrefix(hex, "[]byte{"), "}")
	for _, form := range []string{canary, decimal, hex, fmt.Sprintf("%x", canary), fmt.Sprintf("%X", canary)} {
		if strings.Contains(output, form) {
			t.Errorf("%s disclosed the canary", format)
			return
		}
	}
}
