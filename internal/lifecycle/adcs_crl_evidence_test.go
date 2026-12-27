package lifecycle

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/windowscrl"
)

func (w *listWorld) requireProof(first, strongest int, at time.Time, number string) {
	w.t.Helper()
	ctx := w.t.Context()
	var original int
	w.must(w.db.SQL().QueryRowContext(ctx, `SELECT first_reason FROM adcs_revocation_evidence WHERE version_id='ver_new'`).Scan(&original))
	got, err := (windowscrl.Reader{Clock: w.clk}).Revoked(ctx, w.db.SQL(), "ca", "ab")
	w.must(err)
	if original != first || got.State != windowscrl.Proven || got.Reason != strongest || got.Since == nil || !got.Since.Equal(at) || got.Number != number {
		w.t.Fatalf("first reason %d, evidence %+v, want first %d at %v on list %s, strongest %d", original, got, first, at, number, strongest)
	}
}

func TestADCSListReasonChange(t *testing.T) {
	for _, tc := range []struct {
		name          string
		reasons, want []int
	}{
		{"superseded then key compromise", []int{4, 1, 4, 8}, []int{4, 1, 1, 1}},
		{"key compromise then superseded", []int{1, 4, 6}, []int{1, 1, 1}},
		{"superseded then unspecified then CA compromise", []int{4, 0, 4, 2, 5, 1}, []int{4, 0, 0, 2, 2, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newListWorld(t)
			w.change(ADCSListChange{Enabled: true, Review: w.view().Review})
			w.publish(4, false)
			w.drive(1)
			first := w.clk.Now().Add(-time.Hour)
			for i, reason := range tc.reasons {
				w.clk.Advance(70 * time.Minute)
				entry := x509.RevocationListEntry{SerialNumber: big.NewInt(171), ReasonCode: reason, RevocationTime: first.Add(time.Duration(i) * time.Minute)}
				w.body.Store(w.signedList(int64(5+i), 8*24*time.Hour, nil, entry))
				w.drive(int32(2 + i))
				w.requireProof(tc.reasons[0], tc.want[i], first, "5")
			}
		})
	}
}

func TestADCSListReasonChangeInPair(t *testing.T) {
	for _, tc := range []struct {
		name        string
		full, delta int
	}{
		{"escalate", 4, 1}, {"preserve", 1, 4}, {"same reason with a later date", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newListWorld(t)
			w.change(ADCSListChange{Enabled: true, Review: w.view().Review})
			fresh := []pkix.Extension{w.freshest(strings.TrimSuffix(w.url, "list.crl") + "changes.crl")}
			w.body.Store(w.signedList(4, 8*24*time.Hour, fresh))
			w.drive(1)
			w.change(ADCSListChange{Enabled: true, Review: w.view().Review})
			first := w.clk.Now().Add(-time.Hour)
			entry := x509.RevocationListEntry{SerialNumber: big.NewInt(171), ReasonCode: tc.full, RevocationTime: first}
			w.body.Store(w.signedList(5, 8*24*time.Hour, fresh, entry))
			n, err := asn1.Marshal(5)
			w.must(err)
			indicator := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: n}
			entry.ReasonCode, entry.RevocationTime = tc.delta, first.Add(time.Minute)
			w.delta.Store(w.signedList(6, time.Hour, []pkix.Extension{indicator}, entry))
			w.drive(3)
			if w.view().Number != "6" {
				t.Fatal(w.view())
			}
			w.requireProof(tc.full, 1, first, "5")
		})
	}
}

func TestADCSListFullRemovalOnlyAffectsOneSerial(t *testing.T) {
	w := newListWorld(t)
	w.change(ADCSListChange{Enabled: true, Review: w.view().Review})
	w.publish(4, true)
	w.drive(1)
	w.expect(windowscrl.Proven)
	w.clk.Advance(70 * time.Minute)
	w.body.Store(w.signedList(5, 8*24*time.Hour, nil,
		x509.RevocationListEntry{SerialNumber: big.NewInt(171), ReasonCode: 8, RevocationTime: w.clk.Now().Add(-time.Hour)},
		x509.RevocationListEntry{SerialNumber: big.NewInt(172), ReasonCode: 1, RevocationTime: w.clk.Now().Add(-time.Hour)}))
	w.drive(2)
	view := w.view()
	if view.FailedSince != nil || view.UnknownSince != nil || view.Unknown != 1 || view.Listed != 0 || view.Number != "5" || view.Certificates[0].State != windowscrl.Unknown {
		t.Fatal(view)
	}
	e, err := (windowscrl.Reader{Clock: w.clk}).Revoked(t.Context(), w.db.SQL(), "ca", "ab")
	w.must(err)
	if e.State != windowscrl.Unknown {
		t.Fatal(e)
	}
	w.clk.Advance(70 * time.Minute)
	w.publish(6, false)
	w.drive(3)
	w.expect(windowscrl.NotListed)
}
