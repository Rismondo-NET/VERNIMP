package store

import "testing"

// Synthetic automatic checks around regular sign-ins. Each successful
// check must have a matching intent from the same actor.
func TestSplitUsedLocalUpdaterChecks(t *testing.T) {
	f := splitBootstrapOnly(t, open(t))
	in, out, last := usedSplitEvents()
	check := func(action, actor, outcome, detail string) splitLoginEvent {
		e := localSplitLogin()
		e.actor, e.action, e.kind, e.id, e.outcome, e.detail, e.ts = actor, action, "system", "platform_updates", outcome, detail, 3
		return e
	}
	intent := check("update.check_intent", splitUpdaterActor, "ok", "{}")
	result := check("update.check_result", splitUpdaterActor, "ok", `{"cause":""}`)
	early := func(e splitLoginEvent) splitLoginEvent { e.ts = 2; return e }
	for _, tc := range []struct {
		name   string
		events []splitLoginEvent
		want   error
	}{
		{"after last login", []splitLoginEvent{in, out, last, intent, result}, nil},
		{"between logins", []splitLoginEvent{in, early(intent), early(result), out, last}, nil},
		{"in flight", []splitLoginEvent{in, out, last, intent}, ErrConflict},
		{"result first", []splitLoginEvent{in, out, last, result, intent}, ErrConflict},
		{"failed", []splitLoginEvent{in, out, last, intent, check("update.check_result", splitUpdaterActor, "failed", `{"cause":""}`)}, ErrConflict},
		{"cause", []splitLoginEvent{in, out, last, intent, check("update.check_result", splitUpdaterActor, "ok", `{"cause":"update_check_failed"}`)}, ErrConflict},
		{"manual", []splitLoginEvent{in, out, last, check("update.check_intent", splitAdminNamed, "ok", "{}"),
			check("update.check_result", splitAdminNamed, "ok", `{"cause":""}`)}, nil},
		{"wrong checker", []splitLoginEvent{in, out, last, intent, check("update.check_result", splitAdminNamed, "ok", `{"cause":""}`)}, ErrConflict},
		{"policy", []splitLoginEvent{in, out, last, check("update.policy", splitUpdaterActor, "ok", "{}")}, ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := inventoryTx(t, f.db.SQL())
			_, err := tx.ExecContext(t.Context(), usedSplitSession)
			platformOK(t, err)
			appendUsedSplit(t, tx, tc.events)
			checkUsedSplit(t, tx, tc.want)
		})
	}
}
