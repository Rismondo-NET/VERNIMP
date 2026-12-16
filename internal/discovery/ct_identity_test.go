package discovery

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCTTBSKeepsEncodedIssuerAndNonCTFields(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(value any) []byte {
		t.Helper()
		raw, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	sign := func(tpl, parent *x509.Certificate) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	makeIssuer := func(tag int) *x509.Certificate {
		rn := pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3},
			Value: asn1.RawValue{Tag: tag, Bytes: []byte("Test issuer")}}}}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), RawSubject: marshal(rn),
			NotBefore: now, NotAfter: now.Add(48 * time.Hour), SubjectKeyId: []byte{1, 2, 3},
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		return sign(tpl, tpl)
	}
	issuer, alternate := makeIssuer(asn1.TagPrintableString), makeIssuer(asn1.TagUTF8String)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "example.test"},
		DNSNames: []string{"example.test"}, NotBefore: now, NotAfter: now.Add(time.Hour)}
	tpl.ExtraExtensions = []pkix.Extension{{Id: ctSCTList, Value: marshal([]byte{0, 0})}}
	final := sign(tpl, issuer)
	tpl.ExtraExtensions = []pkix.Extension{{Id: ctPoison, Critical: true, Value: marshal(asn1.RawValue{Tag: asn1.TagNull})}}
	precert, differentEncoding := sign(tpl, issuer), sign(tpl, alternate)
	if final.Issuer.String() != differentEncoding.Issuer.String() || bytes.Equal(final.RawIssuer, differentEncoding.RawIssuer) {
		t.Fatal("fixture must reproduce the same decoded issuer with different encoded bytes")
	}
	if ctTBS(final) == "" || ctTBS(final) != ctTBS(precert) {
		t.Fatal("the poison and SCT list must be excluded from the TBS comparison")
	}
	if ctTBS(final) == ctTBS(differentEncoding) {
		t.Fatal("the original encoded issuer must participate in the comparison")
	}
	tpl.NotAfter = tpl.NotAfter.Add(time.Minute)
	if ctTBS(final) == ctTBS(sign(tpl, issuer)) {
		t.Fatal("the same names, key, issuer and serial cannot hide a different validity period")
	}
}

func TestCTWithoutTBSIdentityKeepsSeparateSightings(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "discovery.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	precert := Sighting{ID: "precertificate", SourceID: "ct_crtsh", Place: "ct:ct_crtsh",
		Fingerprint: "precertificate fingerprint", FirstSeen: now, LastSeen: now,
		Facts: Facts{Serial: "42", Precertificate: true}}
	final := precert
	final.ID, final.Fingerprint, final.Precertificate = "final", "final fingerprint", false
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		for _, x := range []*Sighting{&precert, &final} {
			if err := recordCTIssuance(ctx, tx, x, matchIndex{}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM discovery_sightings`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatal("two certificate fingerprints with unavailable TBS identities were folded together")
	}
}

func TestCTReviewSurvivesSourceAbsence(t *testing.T) {
	for _, mode := range []string{"exact", "precertificate", "final"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			db, err := store.Open(ctx, filepath.Join(t.TempDir(), "discovery.db"))
			must(err)
			t.Cleanup(func() { _ = db.Close() })
			now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
			clk := clock.NewFake(now)
			s := Service{DB: db, Clock: clk, Audit: audit.New(db, clk)}
			s.Engine = engine.New(db, clk, s.Audit, nil)
			alt, err := s.SaveCTSource(ctx, "admin", "", CTSourceInput{Name: "Alternate", BaseURL: "https://ct.example.test/"})
			must(err)
			input := CTWatchInput{Domain: "example.test", SourceID: "ct_crtsh", FallbackSourceID: alt.ID}
			watch, err := s.SaveCTWatch(ctx, "admin", "", input)
			must(err)
			primary := Sighting{ID: "primary", SourceID: input.SourceID, Place: "ct:" + input.SourceID,
				Fingerprint: strings.Repeat("a", 64), FirstSeen: now, LastSeen: now, ctTBS: "same",
				Facts: Facts{Names: []string{input.Domain}, NotAfter: now.Add(time.Hour)}}
			other := primary
			other.ID, other.SourceID, other.Place = "other", alt.ID, "ct:"+alt.ID
			switch mode {
			case "precertificate":
				primary.Fingerprint, primary.Precertificate = "pre", true
			case "final":
				other.Fingerprint, other.Precertificate = "pre", true
			}
			for _, row := range []*Sighting{&primary, &other} {
				must(recordSighting(ctx, db.SQL(), row))
				_, err := db.SQL().ExecContext(ctx, `INSERT INTO discovery_ct_watch_issuances(watch_id,sighting_id) VALUES(?,?)`, watch.ID, row.ID)
				must(err)
			}
			// A grouped issuance may still contain the old representative. Even
			// with the correct digest, the conditional PUT must reject that ID.
			listed, err := s.CTFindings(ctx, watch.ID)
			must(err)
			if len(listed) != 1 || len(listed[0].members) != 2 {
				t.Fatal("expected one grouped issuance")
			}
			member := primary.ID
			if listed[0].Sighting == member {
				member = other.ID
			}
			err = s.AcknowledgeSelectedCT(ctx, "admin", watch.ID, member, "Stale", listed[0].Fingerprint)
			if !errors.Is(err, store.ErrConflict) {
				t.Fatalf("conditional review of a hidden member: got %v, want conflict", err)
			}
			must(s.AcknowledgeCT(ctx, "admin", watch.ID, primary.ID, "Reviewed", false))
			must(db.Tx(ctx, func(tx *sql.Tx) error { return clearCTMembership(ctx, tx, watch.ID, primary.SourceID) }))
			must(s.AcknowledgeCT(ctx, "admin", watch.ID, other.ID, "Reviewed again", false))
			var note string
			must(db.SQL().QueryRowContext(ctx, `SELECT acknowledgement FROM discovery_ct_watch_issuances
				WHERE watch_id=? AND sighting_id=? AND present=0`, watch.ID, primary.ID).Scan(&note))
			if note != "Reviewed again" {
				t.Fatal("the absent source retained an obsolete note")
			}
			must(s.AcknowledgeCT(ctx, "admin", watch.ID, other.ID, "", true))
			assertUnknown := func(sourceCount int) {
				t.Helper()
				found, err := s.CTFindings(ctx, watch.ID)
				must(err)
				if len(found) != 1 || found[0].Class != ctUnknown || len(found[0].SourceIDs) != sourceCount {
					t.Fatalf("unexpected findings after undo: %+v", found)
				}
				var open bool
				must(db.SQL().QueryRowContext(ctx, `SELECT state='open' FROM alerts WHERE object_id=?`, watch.ID).Scan(&open))
				if !open {
					t.Fatal("undo must keep the issuance alert open")
				}
			}
			assertUnknown(0) // Single-source findings use sourceId only.
			job, err := s.PollCT(ctx, "admin", watch.ID, "again")
			must(err)
			plan, err := loadCTPlan(ctx, db.SQL(), job)
			must(err)
			must((ctHandler{s: &s}).apply(ctx, job, plan, map[string]Sighting{primary.Fingerprint: primary}, false, nil, 0))
			assertUnknown(2)
		})
	}
}

func TestCTReviewScope(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "discovery.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_ct_watches(id,source_id,domain,interval_seconds,expected_issuers,paused,revision)
			VALUES('watch','ct_crtsh','example.test',3600,'[]',0,1),('another','ct_crtsh','www.example.test',3600,'[]',0,1)`); err != nil {
			return err
		}
		for _, x := range []Sighting{
			{ID: "final", Fingerprint: "one", ctTBS: "same"},
			{ID: "other-final", Fingerprint: "two", ctTBS: "same"},
			{ID: "invalid", Fingerprint: "one", Facts: Facts{CTProblem: "fingerprint_mismatch"}},
			{ID: "unrelated", Fingerprint: "three", Facts: Facts{Precertificate: true}},
			{ID: "pre", Fingerprint: "four", ctTBS: "same", Facts: Facts{Precertificate: true}},
		} {
			x.SourceID, x.Place = "ct_crtsh", x.ID
			if err := recordSighting(ctx, tx, &x); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_ct_watch_issuances(watch_id,sighting_id,present)
				VALUES('watch',?,?),('another',?,0)`, x.ID, x.ID == "final", x.ID); err != nil {
				return err
			}
		}
		return saveCTReview(ctx, tx, "watch", CTFinding{ctIssuance: ctIssuance{Sighting: "final"}}, "Reviewed")
	})
	if err != nil {
		t.Fatal(err)
	}
	var wrong int
	if err := db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM discovery_ct_watch_issuances
		WHERE (acknowledgement='Reviewed')<>(watch_id='watch' AND sighting_id IN ('final','pre'))`).Scan(&wrong); err != nil {
		t.Fatal(err)
	}
	if wrong != 0 {
		t.Fatalf("%d reviews incorrectly scoped", wrong)
	}
}
