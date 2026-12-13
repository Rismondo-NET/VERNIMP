package workerdouble

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// Adopt asks to be enrolled without a code, as an agent that was installed
// before anyone created an enrolment for it. The request stays pending until an
// administrator compares the key fingerprint and chooses the environment.
func (d *Double) Adopt(ctx context.Context) (int, error) {
	return d.enrolWithout(ctx, true)
}

// EnrolWithoutCode sends a code-free request that does not ask for adoption.
// A correct console refuses it.
func (d *Double) EnrolWithoutCode(ctx context.Context) (int, error) {
	return d.enrolWithout(ctx, false)
}

func (d *Double) enrolWithout(ctx context.Context, adoption bool) (int, error) {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, d.Key)
	if err != nil {
		return 0, err
	}
	body := map[string]any{"hostname": d.Name, "receipt": d.Receipt, "csr": csr}
	if adoption {
		body["adoption"] = true
	}
	status, raw, err := d.Request(ctx, prefix+"enrol", body, nil)
	if err != nil || status != 202 {
		return status, err
	}
	var ans workerchan.Certificate
	if err = json.Unmarshal(raw, &ans); err != nil {
		return status, err
	}
	d.ID = ans.ID
	return status, nil
}
