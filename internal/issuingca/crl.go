package issuingca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func signCRL(g *store.IssuingCAGeneration, issuer *x509.Certificate, key crypto.Signer, now time.Time, days int, number int64,
	entries []x509.RevocationListEntry) error {
	now = now.UTC().Truncate(time.Second)
	next := now.Add(time.Duration(days) * day)
	if issuer.NotAfter.Before(next) {
		next = issuer.NotAfter
	}
	if now.Before(issuer.NotBefore) || !now.Before(next) {
		return errors.New("the issuing CA is outside its validity period")
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: now, NextUpdate: next, RevokedCertificateEntries: entries,
	}, issuer, key)
	if err != nil {
		return err
	}
	g.CRLDER, g.CRLNumber = der, number
	g.CRLThis, g.CRLNext, g.CRLRefresh = now, next, now.Add(next.Sub(now)/2)
	return nil
}

// RefreshCRLs advances the CRL number once per due key and refreshes the
// publications for that key. Each uses its own issuer certificate.
func (a *Authority) RefreshCRLs(ctx context.Context) error {
	a.crlMu.Lock()
	defer a.crlMu.Unlock()
	now := a.Clock.Now()
	q := a.DB.SQL()
	keys, err := store.DueIssuingCRLs(ctx, q, now)
	if err != nil {
		return err
	}
	var errs []error
	type outcome struct {
		next    time.Time
		failure store.IssuingCRLFailure
	}
	outcomes := map[string]outcome{}
	for _, pending := range keys {
		failure, err := store.ReadIssuingCRLFailure(ctx, q, pending.KeyID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if failure.Attempts == 0 || !failure.Next.IsZero() && !now.Before(failure.Next) {
			err := a.refreshCRLKey(ctx, pending, now)
			if err == nil {
				failure = store.IssuingCRLFailure{}
			} else {
				failure.Attempts++
				failure.Next = crlRetryAt(pending.KeyID, failure.Attempts, now)
				failure.Message = err.Error()
				errs = append(errs, err, store.RecordIssuingCRLFailure(ctx, q, pending.KeyID, pending.CAProfileID, failure))
			}
		}
		previous := outcomes[pending.CAProfileID]
		if previous.failure.Attempts == 0 || (failure.Attempts > 0 && pending.NextUpdate.Before(previous.next)) {
			outcomes[pending.CAProfileID] = outcome{pending.NextUpdate, failure}
		}
	}
	for id, result := range outcomes {
		failure := result.failure
		if failure.Attempts == 0 {
			errs = append(errs, a.Audit.CloseAlert(ctx, q, "ca_profile", id, cause.CRLPublicationFailed))
			continue
		}
		var expiry string
		switch {
		case !now.Before(result.next):
			expiry = "The current CRL has expired."
		case !now.Add(day).Before(result.next):
			expiry = "The current CRL expires within 24 hours."
		default:
			expiry = "The current CRL is still valid."
		}
		next := result.next.UTC().Format(time.RFC3339)
		retry := "Automatic refresh is parked. Retry publication after resolving the failure."
		if !failure.Next.IsZero() {
			retry = "Next retry is " + failure.Next.UTC().Format(time.RFC3339) + "."
		}
		message := fmt.Sprintf("Could not publish the CRL: %s. %s Next update is %s. %s", failure.Message, expiry, next, retry)
		errs = append(errs, a.Audit.RaiseAlertWithEvidence(ctx, q, "ca_profile", id, cause.CRLPublicationFailed,
			message, map[string]any{"nextUpdate": next, "reason": failure.Message}))
	}
	return errors.Join(errs...)
}

func crlRetryAt(keyID string, attempt int, now time.Time) time.Time {
	if attempt >= 5 {
		return time.Time{}
	}
	base := 30 * time.Second << (attempt - 1)
	sum := sha256.Sum256([]byte(fmt.Sprintf("crl-retry|%s|%d", keyID, attempt)))
	fraction := float64(binary.BigEndian.Uint32(sum[:4])) / float64(1<<32)
	return now.Add(base + time.Duration(float64(base/4)*fraction))
}

func (a *Authority) refreshCRLKey(ctx context.Context, pending store.DueIssuingCRL, now time.Time) error {
	return a.DB.Tx(ctx, func(tx *sql.Tx) error {
		gens, err := store.IssuingCRLGenerations(ctx, tx, pending.KeyID, now)
		if err != nil {
			return err
		}
		due, err := dueGeneration(ctx, tx, gens, now)
		if err != nil {
			return err
		}
		if due < 0 {
			return store.ClearIssuingCRLFailure(ctx, tx, pending.KeyID)
		}
		g := gens[due]
		p, err := loadPolicy(ctx, tx, g.CAProfileID)
		if err != nil {
			return err
		}
		issuer, err := x509.ParseCertificate(g.CertDER)
		if err != nil {
			return err
		}
		key, err := a.signer(ctx, tx, g, issuer)
		if err != nil {
			return err
		}
		number, err := store.NextIssuingCRLNumber(ctx, tx, pending.KeyID, now)
		if err != nil {
			return err
		}
		if err := updateGenerationCRLs(ctx, tx, gens, key, now, p.CRLValidityDays, number); err != nil {
			return err
		}
		if err := store.CompleteIssuingCRLPublication(ctx, tx, pending.KeyID); err != nil {
			return err
		}
		return a.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "issuing_ca.crl_published",
			ObjectType: "ca_profile", ObjectID: g.CAProfileID, Detail: map[string]any{"generation": g.Generation, "number": number}})
	})
}

func dueGeneration(ctx context.Context, q store.Querier, gens []store.IssuingCAGeneration, now time.Time) (int, error) {
	for i, g := range gens {
		if now.Before(g.CRLThis) {
			continue
		}
		if !now.Before(g.CRLRefresh) && g.CRLNext.Before(g.NotAfter) {
			return i, nil
		}
		pending, err := store.HasPendingIssuingRevocations(ctx, q, g.ID)
		if err != nil || pending {
			return i, err
		}
	}
	return -1, nil
}

func updateGenerationCRLs(ctx context.Context, q store.Querier, gens []store.IssuingCAGeneration, key crypto.Signer, now time.Time, days int, number int64) error {
	for _, g := range gens {
		if now.Before(g.CRLThis) {
			continue // retain a later publication on a clock that has been set back
		}
		issuer, err := x509.ParseCertificate(g.CertDER)
		if err != nil {
			return err
		}
		if err := pki.KeyMatchesCertificate(key, issuer); err != nil {
			return err
		}
		entries, err := generationRevocations(ctx, q, g.ID)
		if err != nil {
			return err
		}
		if err := signCRL(&g, issuer, key, now, days, number, entries); err != nil {
			return err
		}
		if err := store.UpdateIssuingCRL(ctx, q, g); err != nil {
			return err
		}
		if err := store.MarkIssuingRevocationsPublished(ctx, q, g); err != nil {
			return err
		}
	}
	return nil
}

func generationRevocations(ctx context.Context, q store.Querier, id string) ([]x509.RevocationListEntry, error) {
	rows, err := store.IssuingGenerationRevocations(ctx, q, id)
	if err != nil {
		return nil, err
	}
	entries := make([]x509.RevocationListEntry, 0, len(rows))
	for _, row := range rows {
		serial, ok := new(big.Int).SetString(row.Serial, 16)
		if !ok || serial.Sign() <= 0 {
			return nil, errors.New("a stored revocation has an invalid certificate serial")
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: row.Revoked, ReasonCode: row.ReasonCode})
	}
	return entries, nil
}
