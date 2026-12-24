package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServiceBindingNotice(t *testing.T) {
	t.Parallel()
	fp, scope := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	row := func(id, phase, address string) string {
		extra := ""
		if phase == "bind_intent" {
			extra = `,"previous":"","written":"` + fp + `","scope":"` + scope + `"`
		}
		return `{"phase":"` + phase + `","id":"` + id + `","binding":{"kind":"http_sys_app","params":{"address":"` + address +
			`","port":"8443","app_id":"7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10"}}` + extra + "}\n"
	}
	intent := row("op_1", "bind_intent", "0.0.0.0")
	const open, unreadable, settled = "unfinished", "cannot be read", ""
	for name, tc := range map[string]struct{ journal, want string }{
		"empty":                       {"", settled},
		"open":                        {intent, open},
		"written":                     {intent + row("op_1", "bind_effect", "0.0.0.0"), settled},
		"not written":                 {intent + row("op_1", "bind_unapplied", "0.0.0.0"), settled},
		"cleared":                     {intent + row("op_1", "bind_cleared", "0.0.0.0"), settled},
		"opened again":                {intent + row("op_1", "bind_unapplied", "0.0.0.0") + row("op_2", "bind_intent", "0.0.0.0"), open},
		"another one is settled":      {intent + row("op_2", "bind_intent", "::") + row("op_2", "bind_effect", "::"), open},
		"operation without its lease": {row("op_9", "bind_intent", "0.0.0.0") + row("op_9", "bind_effect", "0.0.0.0"), unreadable},
		"closed by another operation": {intent + row("op_2", "bind_effect", "0.0.0.0"), unreadable},
		"closed without an intent":    {row("op_1", "bind_effect", "0.0.0.0"), unreadable},
		"unknown phase":               {intent + row("op_1", "bind_later", "0.0.0.0"), unreadable},
		"torn row":                    {intent + strings.TrimSuffix(row("op_1", "bind_effect", "0.0.0.0"), "\n"), unreadable},
		"another kind":                {strings.Replace(intent, "http_sys_app", "winrm_https", 1), unreadable},
		"extra member":                {strings.Replace(intent, "{", `{"more":1,`, 1), unreadable},
		"no scope":                    {strings.Replace(intent, scope, "", 1), unreadable},
		"no port":                     {strings.Replace(intent, `"8443"`, `"0"`, 1), unreadable},
	} {
		dir := t.TempDir()
		for file, text := range map[string]string{
			"journal.jsonl":       "{\"id\":\"op_1\",\"phase\":\"intent\"}\n{\"id\":\"op_2\",\"phase\":\"intent\"}\n",
			serviceBindingJournal: tc.journal,
		} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		notice := serviceBindingNotice(dir)
		if tc.want == settled && notice != "" || !strings.Contains(notice, tc.want) {
			t.Errorf("%s: %q", name, notice)
		}
		if tc.want == open && (!strings.Contains(notice, "0.0.0.0:8443") || !strings.Contains(notice, fp)) {
			t.Errorf("%s does not name the registration: %q", name, notice)
		}
	}
	if notice := serviceBindingNotice(t.TempDir()); notice != "" {
		t.Errorf("no journal: %q", notice)
	}
}

func TestServiceBindingNoticeCountsAndLimits(t *testing.T) {
	t.Parallel()
	fp := strings.Repeat("ab", 32)
	row := func(address string) string {
		return `{"phase":"bind_intent","id":"op_1","binding":{"kind":"http_sys_app","params":{"address":"` + address +
			`","port":"8443","app_id":"7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10"}},"previous":"","written":"` + fp + `","scope":"` + fp + "\"}\n"
	}
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("journal.jsonl", "{\"id\":\"op_1\",\"phase\":\"intent\"}\n")
	write(serviceBindingJournal, row("::")+row("0.0.0.0"))
	if notice := serviceBindingNotice(dir); !strings.Contains(notice, "0.0.0.0:8443") || !strings.Contains(notice, "and 1 more") {
		t.Errorf("two open changes: %q", notice)
	}
	write(serviceBindingJournal, strings.Repeat(row("0.0.0.0"), (4<<20)/len(row("0.0.0.0"))+1))
	if notice := serviceBindingNotice(dir); notice != unreadableServiceBindings() {
		t.Errorf("a record over the limit: %q", notice)
	}
}
