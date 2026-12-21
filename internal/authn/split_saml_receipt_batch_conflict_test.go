package authn

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

func TestSplitSAMLReceiptBatchReferences(t *testing.T) {
	ctx := t.Context()
	s, b := newSAMLBatch(t)
	tx := samlReceiptSnapshot(t, s)
	got := b.read(t, tx)
	for name, change := range map[string]func(*samlBatchFixture){
		"nil":             func(x *samlBatchFixture) { x.work, x.bindings = nil, nil },
		"empty":           func(x *samlBatchFixture) { x.work, x.bindings = x.work[:0], x.bindings[:0] },
		"missing work":    func(x *samlBatchFixture) { x.work = x.work[:1] },
		"missing binding": func(x *samlBatchFixture) { x.bindings = x.bindings[:1] },
		"subset":          func(x *samlBatchFixture) { x.work, x.bindings = x.work[:1], x.bindings[:1] },
		"extra": func(x *samlBatchFixture) {
			x.work, x.bindings = append(x.work, x.work[0]), append(x.bindings, x.bindings[0])
		},
		"duplicate": func(x *samlBatchFixture) { x.work[1] = x.work[0] },
		"reversed":  func(x *samlBatchFixture) { slices.Reverse(x.work) },
		"platform":  func(x *samlBatchFixture) { x.id = store.NewID("inst") },
		"prefix": func(x *samlBatchFixture) {
			x.head = audit.Head{Seq: got[0].Seq, Rows: int(got[0].Seq), Hash: got[0].Hash}
		},
		"head hash":   func(x *samlBatchFixture) { x.head.Hash = got[0].Hash },
		"head rows":   func(x *samlBatchFixture) { x.head.Rows++ },
		"intent seq":  func(x *samlBatchFixture) { x.work[1].Intent.Seq++ },
		"intent hash": func(x *samlBatchFixture) { x.work[1].Intent.Hash = got[0].Hash },
		"correlation": func(x *samlBatchFixture) { x.work[1].Intent.CorrelationID = x.work[0].Intent.CorrelationID },
		"reason":      func(x *samlBatchFixture) { x.work[1].Intent.Reason = SAMLRevokeLost },
		"prior role":  func(x *samlBatchFixture) { x.work[1].Intent.PreviousRole = "operator" },
		"generation":  func(x *samlBatchFixture) { x.work[1].Target.Generation++; x.work[1].Intent.Generation++ },
		"default":     func(x *samlBatchFixture) { x.work[1].Target.Default = false },
		"state time": func(x *samlBatchFixture) {
			x.work[1].Target.StateSince = x.work[1].Target.StateSince.Add(time.Millisecond)
		},
		"schema":            func(x *samlBatchFixture) { x.work[1].Target.SchemaVersion++ },
		"binding platform":  func(x *samlBatchFixture) { x.bindings[1].PlatformInstanceID = store.NewID("inst") },
		"binding tenant":    func(x *samlBatchFixture) { x.bindings[1].TenantID = splitSecond },
		"binding cell":      func(x *samlBatchFixture) { x.bindings[1].CellInstanceID = store.NewID("inst") },
		"binding user":      func(x *samlBatchFixture) { x.bindings[1].UserID = store.NewID("usr") },
		"subject first":     func(x *samlBatchFixture) { x.bindings[0].IDPSubject = accessGroup },
		"subject repeated":  func(x *samlBatchFixture) { x.bindings[1].IDPSubject = accessGroup },
		"provider repeated": func(x *samlBatchFixture) { x.bindings[1].IDPTenant = accessGroup },
		"foreign source":    func(x *samlBatchFixture) { x.bindings[1].Source = store.LDAPIdentityTenant },
		"lookup only":       func(x *samlBatchFixture) { x.bindings[1].UserRole = "" },
		"unknown role":      func(x *samlBatchFixture) { x.bindings[1].UserRole = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			x := b
			x.work, x.bindings = slices.Clone(b.work), slices.Clone(b.bindings)
			change(&x)
			x.refuse(t, ctx, tx)
		})
	}
	if !slices.Equal(b.read(t, tx), got) {
		t.Fatal("rejected input changed results")
	}
}

func TestSplitSAMLReceiptBatchState(t *testing.T) {
	t.Parallel()
	for name, statement := range map[string]string{
		"enabled":                `UPDATE users SET disabled=0`,
		"retired":                `UPDATE users SET retired=1,idp_subject='',idp_tenant=''`,
		"local":                  `UPDATE users SET idp_subject='',idp_tenant=''`,
		"login":                  `UPDATE users SET idp_login='fixture'`,
		"local credential field": `UPDATE users SET password_hash='fixture'`,
		"subject":                `UPDATE users SET idp_subject=?`,
		"tenant":                 `UPDATE users SET idp_tenant=?`,
		"blob subject":           `UPDATE users SET idp_subject=cast(idp_subject AS BLOB)`,
		"blob disabled":          `UPDATE users SET disabled=cast(disabled AS BLOB)`,
		"ambiguous pair": `INSERT INTO users(id,username,password_hash,role,disabled,created_ms,idp_tenant,idp_subject)
			SELECT 'other','other','',role,1,created_ms,idp_tenant,cast(idp_subject AS BLOB) FROM users`,
		"ambiguous id": `INSERT INTO users(id,username,password_hash,role,disabled,created_ms)
			SELECT cast(id AS BLOB),'other','',role,1,created_ms FROM users`,
		"split keys": `UPDATE users SET idp_subject='',idp_tenant='';
			INSERT INTO users(id,username,password_hash,role,disabled,created_ms,idp_tenant,idp_subject)
			VALUES('other','other','','viewer',1,1,?1,?2)`,
		"invalid pair":   `UPDATE users SET idp_subject=?`,
		"suspended":      `UPDATE tenants SET state='suspended'`,
		"new generation": `UPDATE tenants SET generation=generation+1`,
		"schema drift":   `UPDATE tenants SET schema_version=schema_version+1`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s, b := newSAMLBatch(t)
			var args []any
			switch name {
			case "subject":
				args = []any{idfixture.UUID(15)}
			case "tenant":
				args = []any{idfixture.UUID(16)}
			case "invalid pair":
				args = []any{idfixture.UUID(0)}
			case "split keys":
				args = []any{b.bindings[0].IDPTenant, b.bindings[0].IDPSubject}
			}
			_, err := s.DB.SQL().ExecContext(ctx, statement, args...)
			accessOK(t, err)
			if name == "invalid pair" {
				for n := range b.bindings {
					b.bindings[n].IDPSubject = idfixture.UUID(0)
				}
			}
			tx := samlReceiptSnapshot(t, s)
			observations, err := ReadSAMLRevocationReceiptsTx(ctx, tx, b.id, b.head)
			accessOK(t, err)
			// Even passing the changed target as expected cannot make a
			// suspended, obsolete or wrong-schema generation eligible.
			for n, r := range observations {
				if !r.Observed {
					t.Fatal("missing historical observation")
				}
				b.work[n] = r.Work
			}
			b.refuse(t, ctx, tx)
		})
	}
}

func TestSplitSAMLReceiptBatchCellAlias(t *testing.T) {
	ctx := t.Context()
	s, b := newSAMLBatch(t)
	accessOK(t, s.DB.Tx(ctx, func(tx *sql.Tx) error {
		accessOK(t, store.CreateTenant(ctx, tx, store.Tenant{ID: splitSecond, Name: "Second", Created: s.Clock.Now(), SchemaVersion: b.work[0].Target.SchemaVersion}))
		targets, err := SAMLRevocationTargetsTx(ctx, tx, b.id, nil)
		accessOK(t, err)
		if len(targets) != 2 || targets[1].TenantID != splitSecond {
			t.Fatal("missing second active generation")
		}
		return s.samlRevocationIntentsTx(ctx, tx, b.bindings[0].UserID, []samlAssignmentDelta{{Target: targets[1], Change: samlAccountBlocked}})
	}))
	_, b.work = samlReceiptWork(t, s, b.id)
	other := b.bindings[0]
	other.TenantID = splitSecond
	b.bindings = append(b.bindings, other)
	// The two independently shaped claims agree on every field per row,
	// but a single physical instance cannot belong to both active tenants.
	cell := audit.Head{Seq: 6, Rows: 6, Hash: strings.Repeat("cd", 32)}
	accessOK(t, s.Audit.Append(ctx, samlReceiptEvent(b.work[2].Intent, other.CellInstanceID, cell)))
	var err error
	b.head, err = s.Audit.Head(ctx)
	accessOK(t, err)
	tx := samlReceiptSnapshot(t, s)
	got, err := ReadSAMLRevocationReceiptsTx(ctx, tx, b.id, b.head)
	accessOK(t, err)
	if len(got) != 3 || !got[2].Observed || got[2].CellInstanceID != got[0].CellInstanceID {
		t.Fatal("expected an individually matching but shared instance")
	}
	b.refuse(t, ctx, tx)
}

func TestSplitSAMLReceiptBatchEmpty(t *testing.T) {
	ctx := t.Context()
	p := prepareSplitSAML(t)
	p.activate(t)
	accessOK(t, p.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.begin"}))
	h, work := samlReceiptWork(t, p.service, p.platformID)
	if len(work) != 0 {
		t.Fatal("expected no intents")
	}
	b := samlBatchFixture{id: p.platformID, head: h, work: work, bindings: []store.SplitCellDirectoryBinding{}}
	b.refuse(t, ctx, samlReceiptSnapshot(t, p.service))
}

func TestSplitSAMLReceiptBatchSnapshot(t *testing.T) {
	ctx := t.Context()
	s, b := newSAMLBatch(t)
	tx := samlReceiptSnapshot(t, s)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	b.refuse(t, nil, tx)
	b.refuse(t, cancelled, tx)
	b.refuse(t, ctx, nil)
	accessOK(t, tx.Rollback())
	b.refuse(t, ctx, tx)
	accessOK(t, s.DB.Tx(ctx, func(writer *sql.Tx) error {
		b.refuse(t, ctx, writer)
		return nil
	}))
	accessOK(t, s.DB.Tx(ctx, func(writer *sql.Tx) error {
		return s.samlRevocationIntentsTx(ctx, writer, b.bindings[0].UserID, []samlAssignmentDelta{{Target: b.work[0].Target, Change: samlIncomplete}})
	}))
	b.head, b.work = samlReceiptWork(t, s, b.id)
	tx = samlReceiptSnapshot(t, s)
	short := b
	short.work = b.work[:2]
	short.refuse(t, ctx, tx)
	b.bindings = append(b.bindings, b.bindings[0])
	b.refuse(t, ctx, tx)
}
