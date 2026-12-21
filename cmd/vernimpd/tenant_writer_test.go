package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func writerFixture(dir string) writerHeader {
	return writerHeader{
		Launch:   app.TenantLaunch{Version: version, First: filepath.Join(dir, "first"), Enrollment: [32]byte{1}},
		Database: filepath.Join(dir, "state.db"), KeyFile: filepath.Join(dir, "key"), AttemptID: "fixture",
	}
}

func TestWriterFraming(t *testing.T) {
	h := writerFixture(t.TempDir())
	raw, err := h.frame()
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(raw), strings.NewReader("proposal\n")), maxTenantLaunch)
	got, err := readWriterHeader(r)
	if err != nil || got != h {
		t.Fatal("wrong header")
	}
	if next, err := r.ReadString('\n'); err != nil || next != "proposal\n" {
		t.Fatal("lost proposal")
	}
	for name, input := range map[string]string{
		"empty": "", "null": "null\n", "oversize": strings.Repeat("x", maxTenantLaunch) + "\n",
		"duplicate": "{\"Launch\":{}," + string(raw[1:]), "unknown": "{\"work\":true," + string(raw[1:]),
		"truncated": string(raw[:len(raw)-1]), "changed version": strings.Replace(string(raw), `"Version":"`, `"Version":"other`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := readWriterHeader(bufio.NewReaderSize(strings.NewReader(input), maxTenantLaunch))
			if err != errTenantChild || got != (writerHeader{}) {
				t.Fatal("unexpected header")
			}
		})
	}
	h.KeyFile = string([]byte{0xff})
	if _, err := h.frame(); err != errTenantChild {
		t.Fatal("lossy path conversion")
	}
}

func TestTenantWriterRejects(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:0","database":"state.db","kek_file":"key","allowed_hosts":["console.example.test"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"database", "key", "missing enrollment", "ordinary file"} {
		t.Run(name, func(t *testing.T) {
			h := writerFixture(dir)
			if name == "database" {
				h.Database += ".other"
			}
			if name == "key" {
				h.KeyFile += ".other"
			}
			_, loadErr := h.load(path)
			if (loadErr == nil) != (name != "database" && name != "key") {
				t.Fatal("writer path binding")
			}
			raw, err := h.frame()
			if err != nil {
				t.Fatal(err)
			}
			in, source, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			if _, err = source.Write(raw); err != nil {
				t.Fatal(err)
			}
			if err = source.Close(); err != nil {
				t.Fatal(err)
			}
			if name == "ordinary file" {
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
			err = runTenantWriter(t.Context(), path, in, out, clock.Real())
			if e := out.Close(); e != nil {
				t.Fatal(e)
			}
			data, e := io.ReadAll(sink)
			if e != nil || err != errTenantChild || len(data) != 0 {
				t.Fatal("unexpected writer response")
			}
			files, e := os.ReadDir(dir)
			if e != nil || len(files) != 1 {
				t.Fatal("unexpected new file")
			}
		})
	}
}
