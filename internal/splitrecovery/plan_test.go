package splitrecovery

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func testPlan(t *testing.T) (Plan, Intent) {
	t.Helper()
	version, err := store.LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	i := testIntent()
	p := Plan{
		IntentRef: i.IntentRef, CellInstanceID: i.CellInstanceID,
		TenantID: i.TenantID, TenantName: i.TenantName, AdminID: i.AdminID,
		ServerVersion: i.ServerVersion, SchemaVersion: version,
		H0:               audit.Head{Seq: 4, Rows: 4, Hash: strings.Repeat("e", 64)},
		ProjectionSHA256: strings.Repeat("f", 64), PreviewMS: 1000, DeadlineMS: 61000,
	}
	return p, i
}

func TestPlanCanonicalDigest(t *testing.T) {
	p, i := testPlan(t)
	// Independent byte contract, including JSON escaping, field order and the
	// fixed projection. An embedded schema bump changes only the schema field.
	want := `{"Format":"offline-split-plan-v1","Action":"activate_tenant_separation","SourceRole":"combined",` +
		`"DefaultGeneration":1,"ProjectionRule":"local-single-platform-admin-v1",` +
		`"AttemptID":"split_aaaaaaaaaaaaaaaaaaaaaaaa","InstallationID":"inst_111111111111111111111111",` +
		`"ApprovalID":"apv_bbbbbbbbbbbbbbbbbbbbbbbb","CellInstanceID":"inst_222222222222222222222222",` +
		`"TenantID":"tenant_aaaaaaaaaaaaaaaaaaaaaaaa","TenantName":"Prüfung \u0026 Beispiel","AdminID":"usr_cccccccccccccccccccccccc",` +
		`"ServerVersion":"0.1.36","SchemaVersion":` + strconv.Itoa(p.SchemaVersion) +
		`,"H0":{"seq":4,"hash":"` + strings.Repeat("e", 64) + `","rows":4},` +
		`"ProjectionSHA256":"` + strings.Repeat("f", 64) + `","PreviewMS":1000,"DeadlineMS":61000}`
	body, err := p.Canonical()
	if err != nil || string(body) != want {
		t.Fatal("unexpected canonical plan")
	}
	body[0] = 0
	sum := sha256.Sum256([]byte(want))
	d, err := p.Digest()
	if err != nil || d != hex.EncodeToString(sum[:]) || p.CheckIntent(i, d, i.ChainHead) != nil {
		t.Fatal("digest or admission boundary mismatch")
	}
	// The later H is not part of P. Only the caller can verify its events.
	i.ChainHead.Hash = strings.Repeat("9", 64)
	if err := p.CheckIntent(i, d, i.ChainHead); err != nil {
		t.Fatal("plan digest unexpectedly depended on the later hash")
	}
}

func TestPlanInvalid(t *testing.T) {
	original, i := testPlan(t)
	for name, change := range map[string]func(*Plan){
		"zero":               func(p *Plan) { *p = Plan{} },
		"attempt":            func(p *Plan) { p.AttemptID = p.ApprovalID },
		"installation":       func(p *Plan) { p.InstallationID = "" },
		"approval":           func(p *Plan) { p.ApprovalID = "" },
		"cell":               func(p *Plan) { p.CellInstanceID = p.InstallationID },
		"tenant":             func(p *Plan) { p.TenantID = p.AdminID },
		"admin":              func(p *Plan) { p.AdminID = p.TenantID },
		"untrimmed":          func(p *Plan) { p.TenantName += " " },
		"invalid encoding":   func(p *Plan) { p.TenantName = "x\xff" },
		"control":            func(p *Plan) { p.TenantName = "a\nb" },
		"registry spelling":  func(p *Plan) { p.TenantName = "a/b" },
		"name length":        func(p *Plan) { p.TenantName = strings.Repeat("ä", 129) },
		"oversize":           func(p *Plan) { p.TenantName = strings.Repeat("A", maxEvidenceSize+1) },
		"missing release":    func(p *Plan) { p.ServerVersion = "" },
		"release alias":      func(p *Plan) { p.ServerVersion = "0.01.36" },
		"release suffix":     func(p *Plan) { p.ServerVersion += "-dev" },
		"old schema":         func(p *Plan) { p.SchemaVersion-- },
		"future schema":      func(p *Plan) { p.SchemaVersion++ },
		"empty head":         func(p *Plan) { p.H0 = audit.Head{} },
		"genesis":            func(p *Plan) { p.H0.Hash = audit.GenesisHash },
		"head count":         func(p *Plan) { p.H0.Rows++ },
		"head overflow":      func(p *Plan) { p.H0.Seq, p.H0.Rows = math.MaxInt-4, math.MaxInt-4 },
		"missing projection": func(p *Plan) { p.ProjectionSHA256 = "" },
		"null projection":    func(p *Plan) { p.ProjectionSHA256 = strings.Repeat("0", 64) },
		"projection alias":   func(p *Plan) { p.ProjectionSHA256 = strings.ToUpper(p.ProjectionSHA256) },
		"non hex":            func(p *Plan) { p.ProjectionSHA256 = strings.Repeat("g", 64) },
		"short":              func(p *Plan) { p.ProjectionSHA256 = p.ProjectionSHA256[:63] },
		"missing preview":    func(p *Plan) { p.PreviewMS = 0 },
		"negative preview":   func(p *Plan) { p.PreviewMS = -1 },
		"empty window":       func(p *Plan) { p.DeadlineMS = p.PreviewMS },
		"backwards":          func(p *Plan) { p.DeadlineMS = p.PreviewMS - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			p := original
			change(&p)
			if b, err := p.Canonical(); err != errPlan || b != nil {
				t.Fatal("invalid plan returned canonical bytes")
			}
			if d, err := p.Digest(); err != errPlan || d != "" || p.CheckIntent(i, d, i.ChainHead) != errPlan {
				t.Fatal("invalid plan returned or matched a digest")
			}
		})
	}
}

func TestPlanBindsEveryInput(t *testing.T) {
	p, i := testPlan(t)
	d, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Plan){
		"attempt":           func(q *Plan) { q.AttemptID = "split_" + strings.Repeat("3", 24) },
		"installation":      func(q *Plan) { q.InstallationID = foreign },
		"approval":          func(q *Plan) { q.ApprovalID = "apv_" + strings.Repeat("3", 24) },
		"cell":              func(q *Plan) { q.CellInstanceID = foreign },
		"tenant":            func(q *Plan) { q.TenantID = otherID },
		"name":              func(q *Plan) { q.TenantName = strings.Repeat("ä", 128) },
		"different unicode": func(q *Plan) { q.TenantName = "Pru\u0308fung & Beispiel" },
		"admin":             func(q *Plan) { q.AdminID = "usr_" + strings.Repeat("3", 24) },
		"release":           func(q *Plan) { q.ServerVersion = "0.1.37" },
		"head hash":         func(q *Plan) { q.H0.Hash = strings.Repeat("1", 64) },
		"head position":     func(q *Plan) { q.H0.Seq++; q.H0.Rows++ },
		"projection":        func(q *Plan) { q.ProjectionSHA256 = strings.Repeat("1", 64) },
		"preview":           func(q *Plan) { q.PreviewMS++ },
		"deadline":          func(q *Plan) { q.DeadlineMS++ },
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			change(&q)
			other, err := q.Digest()
			if err != nil || other == d || q.CheckIntent(i, d, i.ChainHead) != errPlan {
				t.Fatal("altered plan not distinguished by pinned digest")
			}
		})
	}
}

func TestPlanRequiresExactIntentAndHead(t *testing.T) {
	p, original := testPlan(t)
	d, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", strings.ToUpper(d), d + " ", original.ChainHead.Hash} {
		if p.CheckIntent(original, bad, original.ChainHead) != errPlan {
			t.Fatal("unconfirmed digest accepted")
		}
	}
	for name, change := range map[string]func(*Intent){
		"attempt":          func(i *Intent) { i.AttemptID = "split_" + strings.Repeat("3", 24) },
		"installation":     func(i *Intent) { i.InstallationID = foreign },
		"approval":         func(i *Intent) { i.ApprovalID = "apv_" + strings.Repeat("3", 24) },
		"cell":             func(i *Intent) { i.CellInstanceID = foreign },
		"tenant":           func(i *Intent) { i.TenantID = otherID },
		"name":             func(i *Intent) { i.TenantName = strings.ToLower(i.TenantName) },
		"admin":            func(i *Intent) { i.AdminID = "usr_" + strings.Repeat("3", 24) },
		"release":          func(i *Intent) { i.ServerVersion = "0.1.37" },
		"other valid hash": func(i *Intent) { i.ChainHead.Hash = strings.Repeat("1", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			i := original
			change(&i)
			if !i.valid() || p.CheckIntent(i, d, original.ChainHead) != errPlan {
				t.Fatal("expected rejection of a different well-formed intent")
			}
		})
	}
	for name, change := range map[string]func(*audit.Head){
		"H0":                      func(h *audit.Head) { *h = p.H0 },
		"same hash":               func(h *audit.Head) { h.Hash = p.H0.Hash },
		"genesis":                 func(h *audit.Head) { h.Hash = audit.GenesisHash },
		"invalid hash":            func(h *audit.Head) { h.Hash = "" },
		"count":                   func(h *audit.Head) { h.Rows-- },
		"missing admission event": func(h *audit.Head) { h.Seq--; h.Rows-- },
		"extra event":             func(h *audit.Head) { h.Seq++; h.Rows++ },
	} {
		t.Run(name, func(t *testing.T) {
			i := original
			change(&i.ChainHead)
			if p.CheckIntent(i, d, i.ChainHead) != errPlan {
				t.Fatal("matching but impossible admission boundary accepted")
			}
		})
	}
}
