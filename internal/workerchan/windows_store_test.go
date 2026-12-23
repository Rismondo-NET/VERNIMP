package workerchan

import (
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func TestWindowsStorePlaceNeverReachesTheWire(t *testing.T) {
	t.Parallel()
	place := Binding{Kind: WindowsStoreBinding, Params: map[string]string{}}
	if !StorePlace(place.Kind) || StorePlace("rdp_listener") {
		t.Fatal("store place classification is wrong")
	}
	if place.Validate() == nil {
		t.Fatal("the certificate store was accepted as a worker selection")
	}
	fp := strings.Repeat("a", 64)
	previous := ""
	for name, op := range map[string]Operation{
		"bind":      {Kind: Bind, Binding: &place, Fingerprint: fp, Previous: &previous},
		"read":      {Kind: ReadBinding, Binding: &place},
		"inventory": {Kind: Inventory, Fingerprint: fp, Bindings: []Binding{place}},
	} {
		if op.Validate() == nil {
			t.Fatalf("%s operation carried the store binding", name)
		}
	}
	// The read-back the adapter uses names the leaf and no selector.
	if err := (Operation{Kind: Inventory, Fingerprint: fp}).Validate(); err != nil {
		t.Fatalf("targeted inventory refused: %v", err)
	}
	windows, linux := identity{}, identity{Host: Host{Linux: &linuxbinding.HostScope{}}}
	if !windows.acceptsBinding(place) || linux.acceptsBinding(place) {
		t.Fatal("the store place must be accepted for Windows hosts only")
	}
}

// A read that fails ends an inspection, and a service can be held for longer.
func TestInspectionReadsServicesThatCanBeHeldLast(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	for _, b := range [][3]string{{"b_1", "wmsvc", "{}"}, {"b_2", "rdgw", "{}"}, {"b_3", "sql_server", `{"instance":"PROD01"}`}, {"b_4", "rdp_listener", "{}"}} {
		if _, err := c.DB.SQL().ExecContext(t.Context(), `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,created_ms)
			VALUES(?,'cn_test','con_test','crt_test',?,?,0)`, b[0], b[1], b[2]); err != nil {
			t.Fatal(err)
		}
	}
	eng := engine.New(c.DB, clk, c.Audit, slog.New(slog.NewTextHandler(io.Discard, nil)))
	j, _, err := c.SubmitInspection(t.Context(), eng, p.id, "admin", "order")
	if err != nil {
		t.Fatal(err)
	}
	var bindings []Binding
	if err := json.Unmarshal([]byte(j.Params["bindings"]), &bindings); err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, b := range bindings {
		kinds = append(kinds, b.Kind)
	}
	if len(kinds) != 4 || ServiceTarget(kinds[0]) || ServiceTarget(kinds[1]) || !ServiceTarget(kinds[2]) || !ServiceTarget(kinds[3]) {
		t.Fatalf("read in the order %v", kinds)
	}
}

func TestInspectionSkipsTheCertificateStorePlace(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	ctx := t.Context()
	q := c.DB.SQL()
	for _, stmt := range []string{
		`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,created_ms) VALUES('b_store','cn_test','con_test','crt_test','windows_store','{}',0)`,
		`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,created_ms) VALUES('b_rdp','cn_test','con_test','crt_test','rdp_listener','{}',0)`,
	} {
		if _, err := q.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	eng := engine.New(c.DB, clk, c.Audit, slog.New(slog.NewTextHandler(io.Discard, nil)))
	j, created, err := c.SubmitInspection(ctx, eng, p.id, "admin", "store")
	if err != nil || !created {
		t.Fatalf("inspection: %v, created %v", err, created)
	}
	var bindings []Binding
	if err := json.Unmarshal([]byte(j.Params["bindings"]), &bindings); err != nil {
		t.Fatal(err)
	}
	if len(bindings) != 1 || bindings[0].Kind != "rdp_listener" {
		t.Fatalf("inspection selectors: %v", bindings)
	}
	steps := c.InspectionHandler().Steps(j)
	if len(steps) != 2 || steps[0].Name != "inventory" || steps[1].Name != "read_binding_1" {
		t.Fatalf("inspection steps: %v", steps)
	}
}
