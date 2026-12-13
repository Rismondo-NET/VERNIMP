package awsacm

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// ACM has no undo. A retained leaf must be eligible for a second reimport.
// During rollback only the requested direction matters, including for old plans.
func checkReimport(current, next *x509.Certificate, restoring bool) error {
	if !sameKeyTypeAndSize(current, next) {
		return problem(remote.Conflict, cause.ACMRequestRefused, "ACM reimport requires the same key type and size. Choose a compatible certificate or a new slot.")
	}
	if !preservesUsages(current, next) {
		return problem(remote.Conflict, cause.ACMRequestRefused, "ACM reimport would remove a required key usage or extended key usage. Choose a compatible certificate or a new slot.")
	}
	if !restoring && !preservesUsages(next, current) {
		return problem(remote.Conflict, cause.ACMRequestRefused, "The added key usages would prevent reimporting the previous certificate during rollback. Choose a compatible certificate or a new slot.")
	}
	return nil
}

func sameKeyTypeAndSize(current, next *x509.Certificate) bool {
	switch key := current.PublicKey.(type) {
	case *rsa.PublicKey:
		other, ok := next.PublicKey.(*rsa.PublicKey)
		return ok && key.N.BitLen() == other.N.BitLen()
	case *ecdsa.PublicKey:
		other, ok := next.PublicKey.(*ecdsa.PublicKey)
		return ok && key.Curve == other.Curve
	}
	return false
}

// https://docs.aws.amazon.com/acm/latest/userguide/import-reimport.html
func preservesUsages(from, to *x509.Certificate) bool {
	removed := from.KeyUsage &^ to.KeyUsage
	if from.PublicKeyAlgorithm == x509.ECDSA {
		removed &^= x509.KeyUsageKeyEncipherment
	}
	if removed != 0 {
		return false
	}
	for _, usage := range from.ExtKeyUsage {
		if usage != x509.ExtKeyUsageClientAuth && !slices.Contains(to.ExtKeyUsage, usage) {
			return false
		}
	}
	for _, oid := range from.UnknownExtKeyUsage {
		if !slices.ContainsFunc(to.UnknownExtKeyUsage, oid.Equal) {
			return false
		}
	}
	return true
}
