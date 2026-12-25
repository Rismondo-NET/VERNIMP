package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The record of erased certificate keys lies beside the database that held
// them. The conversion never writes it: it is verified before and after the role
// change, and the default tenant takes it over at its first start
// (erasure.Adopt). The platform holds no certificate key and has no ledger.

// splitLedgerFile returns the ledger beside a closed database, or nil when
// there is none. Its content is authenticated where the keys are at hand.
func splitLedgerFile(path string) (os.FileInfo, bool) {
	info, err := os.Lstat(path + erasure.Suffix)
	if errors.Is(err, os.ErrNotExist) {
		return nil, true
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > erasure.MaxSize || filepath.Base(path) == "platform.db" {
		return nil, false
	}
	return info, true
}

// splitLedgerPin holds the exact ledger, or its absence, across one step.
type splitLedgerPin struct {
	info   os.FileInfo
	digest [32]byte
}

func pinSplitLedger(path string) (splitLedgerPin, bool) {
	var pin splitLedgerPin
	info, ok := splitLedgerFile(path)
	if !ok || info == nil {
		return pin, ok
	}
	digest, err := splitClosedHash(path+erasure.Suffix, info)
	return splitLedgerPin{info, digest}, err == nil
}

func (pin splitLedgerPin) same(path string) bool {
	now, ok := pinSplitLedger(path)
	return ok && now.digest == pin.digest && (now.info == nil) == (pin.info == nil) && (pin.info == nil || os.SameFile(now.info, pin.info))
}

// splitLedgerVerified accepts the ledger of the original database under its
// identity before the first start of the tenant, or under the one afterwards.
func splitLedgerVerified(ctx context.Context, tx *sql.Tx, path string, owners ...erasure.Owner) bool {
	for _, owner := range owners {
		if _, err := erasure.Verify(ctx, tx, path, owner); err == nil {
			return true
		}
	}
	return false
}

// splitKeylessExplained tells why a version has no stored key: a recorded
// erasure, the recorded deletion of its certificate, a requester who kept it and sent only a signing request, a SCEP
// device, or an own CA that signed a request without a job of its own. Anything
// else is a loss. A SCEP device renews with a new key, and only its latest
// signing request is kept, so its enrollments prove the earlier keys.
func splitKeylessExplained(ctx context.Context, tx *sql.Tx, v store.Version, erased map[string]string) (bool, error) {
	if fingerprint, ok := erased[v.ID]; ok && fingerprint == v.Fingerprint {
		return true, nil
	}
	// A deleted certificate needs no key. It can have been deleted before the
	// record of erased keys existed, or after its key was lost.
	if c, err := store.GetCertificate(ctx, tx, v.CertificateID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	} else if err == nil && c.Deleted {
		var recorded bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.audit_log
			WHERE object_type='certificate' AND object_id=? AND action='certificate.deleted' AND outcome='ok')`, c.ID).Scan(&recorded); err != nil || recorded {
			return recorded, err
		}
	}
	// A computer that makes the keys kept the one of every version.
	if custody, err := store.CertificateKeyCustody(ctx, tx, v.CertificateID); err != nil || custody.ConnectionID != "" {
		return err == nil, err
	}
	der, err := store.CertificatePublicCSR(ctx, tx, v.CertificateID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	leaves, perr := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if perr != nil || len(leaves) != 1 {
		return false, nil
	}
	if err == nil {
		if public, _, err := pki.CSRPublicKey(der); err == nil && pki.PublicKeyMatchesCertificate(public, leaves[0]) == nil {
			return true, nil
		}
	}
	var signed bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.scep_requests WHERE state='issued' AND version_id=? AND certificate_id=? AND key_hash=?)`,
		v.ID, v.CertificateID, pki.SPKIFingerprint(leaves[0])).Scan(&signed)
	if err != nil || signed {
		return signed, err
	}
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.issuing_ca_versions WHERE version_id=?1)
		AND NOT EXISTS(SELECT 1 FROM main.jobs WHERE id=?2)`, v.ID, v.OrderID).Scan(&signed)
	return signed, err
}
