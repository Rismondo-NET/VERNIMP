package app

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Every code a check can report must be explained in words of its own.
func TestEveryConversionCodeHasAdvice(t *testing.T) {
	t.Parallel()
	sources := map[string]*regexp.Regexp{
		"../splitpreflight/check.go": regexp.MustCompile(`(?:\{|blockers, )"([a-z_]+)"[,})]`),
		"split_inspect.go":           regexp.MustCompile(`\.(?:add|name)\("([a-z_]+)"`),
		"split_blockers.go":          regexp.MustCompile(`conversionBlocker\("([a-z_]+)"`),
		"tenant_console.go":          regexp.MustCompile(`(?:add|blocked|conversionBlocker|codes, )\(?"([a-z_]+)"\)`),
	}
	advice := conversionAdvices()
	seen := map[string]bool{}
	for name, pattern := range sources {
		body, err := os.ReadFile(name)
		splitCheck(t, err)
		found := pattern.FindAllStringSubmatch(string(body), -1)
		if len(found) < 2 {
			t.Fatalf("%s: found only %d codes; adjust this test to the code", name, len(found))
		}
		for _, m := range found {
			seen[m[1]] = true
			if _, ok := advice[m[1]]; !ok {
				t.Errorf("%s reports %s without advice in split_blockers.go", name, m[1])
			}
		}
	}
	for code, a := range advice {
		if a.title == "" || a.action == "" || strings.Contains(strings.ToLower(a.title+a.action), "stay combined") {
			t.Errorf("%s does not say what is wrong and what to do", code)
		}
	}
	if len(seen) < 30 {
		t.Fatalf("found only %d codes", len(seen))
	}
}

// Nobody should clear one obstacle only to learn about the next, or sign
// colleagues out before the conversion is possible at all.
func TestConversionListsEverythingAtOnce(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(*testing.T, *App)
		want   []string
		object map[string]string // code -> text of its first record
	}{
		"operator": {func(t *testing.T, a *App) {
			ctx, q := t.Context(), a.DB.SQL()
			splitCheck(t, a.Audit.RaiseAlert(ctx, q, "system", "restore", "restored", "Review the restored state."))
			_, err := q.ExecContext(ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
				VALUES('busy','inspect_host','busy','worker_host','x','running',0,1,1)`)
			splitCheck(t, err)
			splitCheck(t, store.PutLDAPSignIn(ctx, q, store.LDAPSignIn{Version: 1, Config: "{}", SessionMinutes: 60}))
			splitCheck(t, a.Audit.Append(ctx, audit.Event{Actor: "system", Action: "version.issued", ObjectType: "certificate", ObjectID: "crt_lost"}))
			now := a.Service.Clock.Now()
			fingerprint := seedVersion(t, a, newTestCA(t, now), []string{"keyless.example.test"}, now.AddDate(0, 0, -1), now.AddDate(0, 1, 0))
			_, err = q.ExecContext(ctx, `UPDATE versions SET key_secret_id='' WHERE fingerprint=?`, fingerprint)
			splitCheck(t, err)
		}, []string{"restore_quarantine", "work_pending", "record_missing", "directory_ldap", "key_missing", "other_sessions"},
			map[string]string{"work_pending": "Running job: inspect_host", "record_missing": "crt_lost"}},
		"unknown data": {func(t *testing.T, a *App) {
			ctx, q := t.Context(), a.DB.SQL()
			_, err := q.ExecContext(ctx, `CREATE TABLE future_feature(id TEXT PRIMARY KEY)`)
			splitCheck(t, err)
			value := vault.SecretString(store.NewID("test"))
			defer value.Zero()
			_, err = a.Keys.Put(ctx, q, "future", "future-credential", value)
			splitCheck(t, err)
		}, []string{"table_unknown", "credential_unknown", "other_sessions"},
			map[string]string{"table_unknown": "future_feature", "credential_unknown": "future-credential"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s := newSeededSite(t)
			token := tokenLine.FindStringSubmatch(s.mustInit())[1]
			a := s.open()
			defer func() { splitCheck(t, a.Close()) }()
			pw := vault.SecretString(store.NewID("test"))
			defer pw.Zero()
			_, err := a.Auth.Bootstrap(ctx, vault.SecretString(token), "admin", pw)
			splitCheck(t, err)
			_, err = a.Auth.Login(ctx, "admin", pw, splitLoginSource)
			splitCheck(t, err)
			session, err := a.Auth.Login(ctx, "admin", pw, splitLoginSource)
			splitCheck(t, err)
			c.change(t, a)
			got := a.checkConsoleOrder(ctx, s.cfg, session.Token, &consoleOrder{Admin: session.User.ID}, vault.Secret{})
			var codes []string
			for _, b := range got.Blockers {
				codes = append(codes, b.Code)
				if b.Title == "" || b.Action == "" {
					t.Errorf("%s has no explanation", b.Code)
				}
				if want := c.object[b.Code]; want != "" && (len(b.Objects) == 0 || b.Objects[0].Label != want) {
					t.Errorf("%s names %v, want %s", b.Code, b.Objects, want)
				}
			}
			if !slices.Equal(codes, c.want) || got.Reason != c.want[0] {
				t.Fatalf("listed %v, want %v", codes, c.want)
			}
		})
	}
}
