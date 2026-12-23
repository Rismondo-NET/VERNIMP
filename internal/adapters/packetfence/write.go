package packetfence

import (
	"context"
	"crypto/rsa"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const checkChain = "?check_chain=enabled"

var httpServices = []string{"haproxy-portal", "haproxy-admin", "api-frontend"}

const radiusService = "radiusd-auth"

type uploadBody struct {
	Certificate   string   `json:"certificate"`
	PrivateKey    string   `json:"private_key"`
	Intermediates []string `json:"intermediate_cas"`
	CA            string   `json:"ca,omitempty"`
}

func allowedWrite(method, path string, body any) bool {
	if method == http.MethodPut {
		p, ok := body.(uploadBody)
		return ok && p.Certificate != "" && p.PrivateKey != "" &&
			(path == certificatePath+KindHTTP+checkChain && p.CA == "" ||
				path == certificatePath+KindRADIUS+checkChain && p.CA != "")
	}
	if method == http.MethodPost && body == nil {
		for _, service := range httpServices {
			if path == restartPath(service) {
				return true
			}
		}
		return path == restartPath(radiusService)
	}
	return false
}

func (s *session) write(ctx context.Context, method, path string, body, result any) error {
	if !allowedWrite(method, path, body) {
		return remote.Errorf(remote.Terminal, "PacketFence operation is outside the write allowlist")
	}
	return s.call(ctx, method, path, body, result)
}

func (a *Adapter) Upload(ctx context.Context, target adapters.Target, b adapters.Binding, change adapters.Change, r adapters.Request) error {
	if err := a.CheckBinding(b); err != nil {
		return err
	}
	name, err := a.Stage(ctx, target, r)
	if err != nil {
		return err
	}
	if change.To != name || !digest.MatchString(change.From) {
		return remote.Errorf(remote.Terminal, "PacketFence upload must replace a planned fingerprint with the intended leaf")
	}
	if err := checkLeaf(b.Kind, r.Bundle.Leaf); err != nil {
		return err
	}
	if b.Kind == KindHTTP && r.Endpoint != nil {
		serverName := r.Endpoint.SNI
		if serverName == "" {
			serverName = r.Endpoint.Host
		}
		if r.Bundle.Leaf.VerifyHostname(serverName) != nil {
			return remote.Errorf(remote.Terminal, "PacketFence HTTP leaf does not cover the planned verification name")
		}
	}
	key, err := pki.ParsePKCS8(r.Key)
	if err != nil || pki.KeyMatchesCertificate(key, r.Bundle.Leaf) != nil {
		return remote.Errorf(remote.Terminal, "PacketFence upload requires the intended leaf's private key")
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return remote.Errorf(remote.Terminal, "PacketFence upload requires an RSA private key")
	}
	chain := make([]string, 0, len(r.Bundle.Chain))
	for _, intermediate := range r.Bundle.Chain {
		if !intermediate.IsCA || intermediate.CheckSignatureFrom(intermediate) == nil {
			return remote.Errorf(remote.Terminal, "PacketFence certificate chain must contain only intermediates")
		}
		chain = append(chain, string(pki.EncodeCertificatesPEM(intermediate)))
	}
	s, err := login(ctx, target)
	if err != nil {
		return err
	}
	defer s.close()
	if err := s.standalone(ctx); err != nil {
		return err
	}
	item, err := s.certificate(ctx, b.Kind)
	if err != nil {
		return err
	}
	current := pki.Fingerprint(item.leaf)
	if current == name && !change.RepairChain {
		return s.confirmKey(ctx, b.Kind)
	}
	if current != change.From {
		return remote.Errorf(remote.Conflict, "PacketFence certificate selection changed since planning")
	}
	keyPEM := pki.MarshalRSAPKCS1(rsaKey)
	defer keyPEM.Zero()
	body := uploadBody{
		Certificate: string(pki.EncodeCertificatesPEM(r.Bundle.Leaf)), PrivateKey: string(keyPEM.Reveal()),
		Intermediates: chain, CA: item.ca,
	}
	return s.write(ctx, http.MethodPut, certificatePath+b.Kind+checkChain, body, nil)
}
