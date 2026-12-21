package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
)

func TestTenantLaunchFraming(t *testing.T) {
	launch := app.TenantLaunch{Version: "test", Installation: "fixture", Attempt: "example", External: "external"}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(launch); err != nil {
		t.Fatal(err)
	}
	raw := buf.String()
	if got, err := readTenantLaunch(strings.NewReader(raw)); err != nil || got != launch {
		t.Fatal("lost canonical launch")
	}
	for name, bad := range map[string]string{
		"empty": "", "null": "null\n", "duplicate": `{"Version":"test",` + raw[1:], "unknown": `{"active":true,` + raw[1:],
		"partial": raw[:len(raw)-1], "trailing": raw + " ", "second": raw + raw, "oversize": strings.Repeat(" ", maxTenantLaunch) + raw,
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := readTenantLaunch(strings.NewReader(bad)); !errors.Is(err, errTenantChild) || got != (app.TenantLaunch{}) {
				t.Fatal("ambiguous request accepted")
			}
		})
	}
}

func TestTenantChildNoOrdinaryStartup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.json")
	if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:0","database":"state.db","kek_file":"key","allowed_hosts":["console.example.test"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"file", "empty", "unconfirmed"} {
		t.Run(mode, func(t *testing.T) {
			in, source, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			if mode == "unconfirmed" {
				if err := json.NewEncoder(source).Encode(app.TenantLaunch{Version: version, Installation: "fixture"}); err != nil {
					t.Fatal(err)
				}
			}
			if err := source.Close(); err != nil {
				t.Fatal(err)
			}
			if mode == "file" {
				in, err = os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer in.Close()
			}
			sink, out, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			var logs bytes.Buffer
			err = runTenantChild(t.Context(), path, in, out, &logs, func(string, string) (net.Listener, error) { t.Fatal("unexpected bind"); return nil, nil })
			if closeErr := out.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			received, readErr := io.ReadAll(sink)
			if err != errTenantChild || readErr != nil || len(received) != 0 || logs.Len() != 0 {
				t.Fatal("unexpected response on refusal")
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 1 {
				t.Fatal("refusal wrote installation state")
			}
		})
	}
}
