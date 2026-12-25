package workerdouble

import (
	"crypto"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// LocalKey is a key that waits on the computer for its certificate.
type LocalKey struct {
	Key     crypto.Signer
	Request []byte
}

// localKey answers a job it knows with the same request. d.mu is held.
func (d *Double) localKey(r workerchan.KeyRequest) (any, error) {
	if made, ok := d.MadeKeys[r.Job]; ok {
		return workerchan.RequestResult{CSR: made.Request}, nil
	}
	key, err := pki.GenerateKey(r.Key)
	if err != nil {
		return nil, err
	}
	sign := func(r workerchan.KeyRequest, key crypto.Signer) ([]byte, error) { return r.Sign(key) }
	if d.AlterRequest != nil {
		sign = d.AlterRequest
	}
	der, err := sign(r, key)
	if err != nil {
		return nil, err
	}
	if d.MadeKeys == nil {
		d.MadeKeys = map[string]LocalKey{}
	}
	d.MadeKeys[r.Job] = LocalKey{key, der}
	return workerchan.RequestResult{CSR: der}, nil
}

func (d *Double) joinLocalKey(data []byte) (crypto.Signer, pki.Bundle, error) {
	b, err := pki.ParseBundle(data)
	if err != nil {
		return nil, b, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, made := range d.MadeKeys {
		if pki.KeyMatchesCertificate(made.Key, b.Leaf) == nil {
			return made.Key, b, nil
		}
	}
	return nil, b, refusal{reason: cause.LocalKeyMissing}
}
