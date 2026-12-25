package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenLdapsSetupFollowsTheJournal(t *testing.T) {
	t.Parallel()
	fp := strings.Repeat("ab", 32)
	row := func(phase string) string {
		if phase == "init_done" {
			return `{"phase":"init_done","id":"op_1","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}},"observed":"` + fp + `"}`
		}
		if phase == "init_intent" {
			return `{"phase":"init_intent","id":"op_1","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}},"mode":"first_activation","written":"` + fp + `","baseline":""}`
		}
		return `{"phase":"` + phase + `","id":"op_1","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}}}`
	}
	for name, tc := range map[string]struct {
		rows []string
		open string
		err  bool
	}{
		"nothing":           {nil, "", false},
		"intent":            {[]string{row("init_intent")}, fp, false},
		"written":           {[]string{row("init_intent"), row("init_written")}, fp, false},
		"recovering":        {[]string{row("init_intent"), row("init_recover")}, fp, false},
		"done":              {[]string{row("init_intent"), row("init_written"), row("init_done")}, "", false},
		"abandoned":         {[]string{row("init_intent"), row("init_abandoned")}, "", false},
		"recovered":         {[]string{row("init_intent"), row("init_recover"), row("init_recovered")}, "", false},
		"admin recovery":    {[]string{row("init_intent"), row("init_recover"), strings.Replace(row("init_recovered"), "{", `{"by":"administrator","place":"returned",`, 1)}, "", false},
		"a second one":      {[]string{row("init_intent"), row("init_written"), row("init_done"), row("init_intent")}, fp, false},
		"written alone":     {[]string{row("init_written")}, "", true},
		"an unknown phase":  {[]string{row("init_intent"), row("init_later")}, "", true},
		"not json":          {[]string{row("init_intent"), "{"}, "", true},
		"a bad fingerprint": {[]string{`{"phase":"init_intent","written":"x"}`}, "", true},
	} {
		data := strings.Join(tc.rows, "\r\n")
		if len(tc.rows) != 0 {
			data += "\r\n"
		}
		open, err := openLdapsSetup(strings.NewReader(data), make(map[string]bool))
		if open != tc.open || (err != nil) != tc.err {
			t.Errorf("%s: %q %v", name, open, err)
		}
	}
	dir := t.TempDir()
	if notice := ldapsSetupNotice(dir); notice != "" {
		t.Fatalf("no journal: %q", notice)
	}
	write := func(text string) {
		if err := os.WriteFile(filepath.Join(dir, ldapsSetupJournal), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(row("init_intent") + "\n" + row("init_abandoned") + "\n")
	if notice := ldapsSetupNotice(dir); notice != unreadableSetup() {
		t.Fatal("a closed operation absent from the main journal appeared settled")
	}
	if err := os.WriteFile(filepath.Join(dir, "journal.jsonl"), []byte("{\"id\":\"op_1\",\"phase\":\"intent\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if notice := ldapsSetupNotice(dir); notice != "" {
		t.Fatalf("abandoned: %q", notice)
	}
	write("\ufeff" + row("init_intent") + "\n")
	if notice := ldapsSetupNotice(dir); !strings.Contains(notice, fp) || !strings.Contains(notice, "stops recovery") {
		t.Fatalf("open: %q", notice)
	}
	write("{")
	if notice := ldapsSetupNotice(dir); !strings.Contains(notice, "cannot be read") {
		t.Fatalf("unreadable: %q", notice)
	}
}

func TestLdapsNoticeNeedsTheWholeJournal(t *testing.T) {
	t.Parallel()
	fp := strings.Repeat("cd", 32)
	row := func(id, phase string) string {
		extra := ""
		if phase == "init_intent" {
			extra = `,"mode":"first_activation","written":"` + fp + `","baseline":""`
		}
		return `{"id":"` + id + `","phase":"` + phase + `","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}}` + extra + "}\n"
	}
	intent := row("op_1", "init_intent")
	abandon := row("op_1", "init_abandoned")
	// A prefix that ends exactly at the read limit must itself be valid.
	// Otherwise the parser might reject a row before reaching the limit.
	pair := intent + abandon
	atLimit := strings.Repeat(strings.Repeat(" ", 4096-len(pair))+pair, 1024)
	if open, err := openLdapsSetup(strings.NewReader(atLimit), make(map[string]bool)); err != nil || open != "" {
		t.Fatalf("complete 4 MiB journal: %q %v", open, err)
	}
	for label, data := range map[string]string{
		"missing newline":               intent + strings.TrimSuffix(abandon, "\n"),
		"empty line":                    intent + "\n" + abandon,
		"long line":                     intent + strings.Repeat(" ", 4096) + abandon,
		"wrong key case":                intent + strings.Replace(abandon, "phase", "Phase", 1),
		"extra member":                  intent + strings.Replace(abandon, "{", `{"unexpected":1,`, 1),
		"repeated member":               intent + strings.Replace(abandon, "{", `{"phase":"init_written",`, 1),
		"bad result":                    intent + row("op_1", "init_recover") + strings.Replace(row("op_1", "init_recovered"), "{", `{"place":"maybe",`, 1),
		"wrong baseline":                strings.Replace(intent, "first_activation", "adopt_served", 1),
		"wrong host case":               strings.ReplaceAll(intent+abandon, "dc.lab.example", "DC.lab.example"),
		"unproven closure":              intent + strings.Replace(abandon, "{", `{"by":"administrator","others":1,`, 1),
		"intent beyond read limit":      atLimit + intent,
		"extra binding parameter":       intent + strings.Replace(abandon, `"dc_fqdn":`, `"other":1,"dc_fqdn":`, 1),
		"other operation closes intent": intent + row("op_2", "init_abandoned"),
		"completion without an intent":  row("op_1", "init_done"),
		"second intent":                 intent + row("op_2", "init_intent"),
		"completion before writing":     intent + row("op_1", "init_done"),
		"recovery without start":        intent + row("op_1", "init_recovered"),
	} {
		if _, err := openLdapsSetup(strings.NewReader(data), make(map[string]bool)); err == nil {
			t.Errorf("%s: incomplete or inconsistent state needs an explicit warning", label)
		}
	}
}
