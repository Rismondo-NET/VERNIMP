package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/builtin"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Whatever the target and the kind of place: a first delivery that a person
// asked for ends as delivered, or it says what it waits for, with a time, an
// action or a cause that leads somewhere. It never just waits. Nothing answers
// here, so no delivery can succeed.
func TestFirstDeliveryNeverWaitsWithoutAnEnd(t *testing.T) {
	for name, tt := range map[string]struct {
		production bool
		window     string
		sql        string
		want       string // of every place, if it is the same everywhere
	}{
		"nothing holds it":    {},
		"not approved":        {production: true, want: "person approve first_delivery_approval"},
		"system paused":       {sql: `UPDATE consumers SET paused=1`, want: "person resume setup_delivery_paused"},
		"certificate paused":  {sql: `UPDATE certificates SET paused=1`, want: "person resume setup_delivery_paused"},
		"credential rejected": {sql: `UPDATE connection_profiles SET status='credential_rejected'`},
		"not issued":          {sql: `DELETE FROM versions`, want: "person order first_delivery_not_ordered"},
		"window is closed":    {window: `{"deliveryWindow":{"days":"daily","startUtc":%q,"endUtc":%q}}`},
		"window is unusable":  {window: `{"deliveryWindow":{"days":"never","startUtc":%q,"endUtc":%q}}`, want: "person  first_delivery_held"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			registry := builtin.Registry()
			for _, build := range builtin.Persistent() {
				registry = registry.With(build(w.app.DB))
			}
			w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
			places := map[string][2]string{} // consumer and binding of a kind
			ctx, q, now := context.Background(), w.app.DB.SQL(), w.clk.Now()
			var config json.RawMessage
			if tt.window != "" {
				config = json.RawMessage(fmt.Sprintf(tt.window, now.UTC().Add(6*time.Hour).Format("15:04"), now.UTC().Add(8*time.Hour).Format("15:04")))
			}
			for _, m := range registry.Manifests() {
				if m.Capabilities.InProcess {
					continue
				}
				for _, kind := range m.BindingKinds {
					key := m.Type + " " + kind.Kind
					n := fmt.Sprint(len(places))
					params := map[string]string{}
					for _, p := range kind.Params {
						params[p] = "value" + n
					}
					for _, o := range kind.Options {
						params[o.Name] = o.Default
					}
					env := map[bool]string{true: "production", false: "lab"}[tt.production]
					backupOK(t, store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: "con_" + n, Name: key, Adapter: m.Type, Host: "127.0.9." + n, Port: 9, Environment: env, AllowLoopback: true, Created: now}))
					backupOK(t, store.CreateConsumer(ctx, q, store.Consumer{ID: "cns_" + n, Name: key, Adapter: m.Type, ConnectionProfileID: "con_" + n, Environment: env, Config: config, Created: now}))
					backupOK(t, store.CreateBinding(ctx, q, store.Binding{ID: "bnd_" + n, ConsumerID: "cns_" + n, ConnectionProfileID: "con_" + n, CertificateID: w.certID, Kind: kind.Kind, Params: params, FirstDelivery: store.FirstDeliveryAutomatic, Created: now}))
					places[key] = [2]string{"cns_" + n, "bnd_" + n}
				}
			}
			if len(places) < 40 {
				t.Fatalf("only %d kinds of place", len(places))
			}
			if tt.sql != "" {
				w.exec(tt.sql)
			}
			w.drive()
			w.clk.Advance(10 * time.Minute)
			for key, at := range places {
				b := w.bindingView(at[0], at[1])
				waiting, _ := b["waiting"].(map[string]any)
				problem, _ := waiting["problem"].(map[string]any)
				delivery, _ := b["deployment"].(map[string]any)
				failure, _ := delivery["failure"].(map[string]any)
				code, _ := problem["code"].(string)
				action, _ := waiting["action"].(string)
				got := fmt.Sprintf("%v %v %v", waiting["state"], action, code)
				switch {
				case tt.want != "":
					if got != tt.want {
						t.Errorf("%s: %s, want %s", key, got, tt.want)
					}
				case waiting == nil:
					if failure["code"] == nil || delivery["state"] == "queued" {
						t.Errorf("%s: the delivery is %v without a cause", key, delivery["state"])
					}
				case waiting["state"] == "person" && code != "", code != "", waiting["opensAt"] != nil:
				default:
					t.Errorf("%s waits without an end: %v", key, waiting)
				}
				if waiting != nil && code != "" && problem["message"] == "" {
					t.Errorf("%s: no sentence for %s", key, code)
				}
				if name == "window is closed" && code == "" && waiting["opensAt"] == nil {
					t.Errorf("%s: the window is not named: %v", key, waiting)
				}
			}
		})
	}
}
