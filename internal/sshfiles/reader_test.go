package sshfiles

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/sshfixture"
	"golang.org/x/crypto/ssh"
)

func certificate(t *testing.T) []byte {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Unix(1, 0), NotAfter: time.Unix(999999, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestPathsAndContent(t *testing.T) {
	for _, p := range []string{"", "/", "a", "/a/", "/a/../b", "/a//b", "/proc/a", "/dev/null", "/sys/a", "/a.key", "/x/server-key.pem", "/x/key.pem", "/a.p8", "/a.PPK", "/a.keystore", "/id_rsa", "/privkey2.pem", "/x.P12", "/x.pfx", "/y.jks", "/ssh_host_rsa_key", "/a*", "/a?", "/a\nb"} {
		if ValidPath(p) {
			t.Errorf("accepted %q", p)
		}
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate(t)})
	for _, tc := range []struct {
		b    []byte
		want string
	}{
		{bytes.Repeat(cert, 33), "not_a_certificate"},
		{append(bytes.Clone(cert), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("test")})...), "not_a_certificate"},
		{append(bytes.Clone(cert), []byte("-----BEGIN "+"PRIVATE KEY-----\nCANARY\n-----END PRIVATE KEY-----")...), "contains_private_key"},
	} {
		r := parse(tc.b)
		if r.Outcome != tc.want || r.Chain != nil || !bytes.Equal(tc.b, make([]byte, len(tc.b))) {
			t.Error(tc.want)
		}
	}
}

func dialer(l net.Listener) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", l.Addr().String())
	}
}

// OpenSSH creates an RSA, an ECDSA and an Ed25519 key. Each is a valid pin.
func TestEveryHostKeyKindCanBePinned(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := []crypto.Signer{rsaKey}
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		ec, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, ec)
	}
	hosts := []ssh.Signer{sshfixture.Signer(t)}
	for _, key := range keys {
		s, err := ssh.NewSignerFromSigner(key)
		if err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, s)
	}
	for _, pinned := range hosts {
		t.Run(pinned.PublicKey().Type(), func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			p := sshfixture.Peer{T: t, Data: certificate(t)}
			done := make(chan struct{})
			go func() { defer close(done); p.Serve(l, hosts...) }()
			ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			pin := HostKey{Fingerprint: ssh.FingerprintSHA256(pinned.PublicKey())}
			got, fp, err := Read(ctx, dialer(l), "inventory", pin, sshfixture.Signer(t), []string{"/live/fullchain.pem"})
			l.Close()
			<-done
			if err != nil || fp.Fingerprint != pin.Fingerprint || fp.Kind != pinned.PublicKey().Type() || got[0].Outcome != "observed" {
				t.Fatal(got, fp, err)
			}
		})
	}
}

func TestSSH(t *testing.T) {
	host, client := sshfixture.Signer(t), sshfixture.Signer(t)
	der := certificate(t)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for scenario, want := range map[string]string{
		"der":        "observed",
		"chain":      "observed",
		"pem":        "observed",
		"private":    "refused_path",
		"wrong":      "invalid_response",
		"large":      "invalid_response",
		"malformed":  "invalid_response",
		"stall":      "disconnected",
		"disconnect": "disconnected",
		"missing":    "missing",
		"denied":     "permission_denied",
		"directory":  "not_regular",
		"fifo":       "not_regular",
		"oversize":   "too_large",
		"growing":    "changed", "extra": "changed", "short": "changed",
		"endless":   "invalid_response",
		"login":     "login_failed",
		"subsystem": "subsystem_failed",
		"pin":       "host_key_changed",
		"combined":  "contains_private_key",
	} {
		t.Run(scenario, func(t *testing.T) {
			p := sshfixture.Peer{T: t, Scenario: scenario, Data: cert}
			switch scenario {
			case "chain":
				p.Data = bytes.Repeat(cert, 2)
			case "der":
				p.Data = der
			case "combined":
				p.Data = append(bytes.Clone(cert), []byte("-----BEGIN "+"RSA PRIVATE KEY-----\nCANARY")...)
			}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			done := make(chan struct{})
			go func() { defer close(done); p.Serve(l, host) }()
			pin := Pin(string(ssh.MarshalAuthorizedKey(host.PublicKey())))
			if scenario == "pin" {
				pin.Fingerprint = ssh.FingerprintSHA256(client.PublicKey())
			}
			timeout := 5 * time.Second
			if scenario == "stall" {
				timeout = time.Second
			}
			ctx, cancel := clock.WithTimeout(t.Context(), timeout)
			defer cancel()
			got, fp, err := Read(ctx, dialer(l), "inventory", pin, client, []string{"/live/fullchain.pem"})
			l.Close()
			<-done
			if err != nil {
				t.Fatal(err)
			}
			if fp.Fingerprint != ssh.FingerprintSHA256(host.PublicKey()) || got[0].Outcome != want {
				t.Fatalf("outcome %s, expected %s, ops %v", got[0].Outcome, want, p.Ops)
			}
			if scenario == "extra" && !slices.Equal(p.Ops, []byte{1, 16, 17, 3, 8, 5, 4}) {
				t.Fatalf("continued reading after excess data: %v", p.Ops)
			}
			if scenario == "pin" && p.Auth != 0 {
				t.Fatal("authenticated before pin")
			}
			if want == "observed" && (!slices.Equal(p.Ops, []byte{1, 16, 17, 3, 8, 5, 5, 4}) || !bytes.Equal(got[0].Chain[0].Raw, der)) {
				t.Error(p.Ops)
			}
			if scenario == "chain" && len(got[0].Chain) != 2 {
				t.Error("lost chain")
			}
			if scenario == "private" && len(p.Ops) != 2 {
				t.Error("opened private key")
			}
		})
	}
}

func TestPinFormat(t *testing.T) {
	host := sshfixture.Signer(t)
	line := string(ssh.MarshalAuthorizedKey(host.PublicKey()))
	cert := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"localhost"}}
	if err := cert.SignCert(rand.Reader, host); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"restrict " + line, "ssh-ed25519 " + line, string(ssh.MarshalAuthorizedKey(cert)), "ssh-rsa " + string(bytes.Split([]byte(line), []byte(" "))[1])} {
		if Pin(bad).Fingerprint != "" {
			t.Fatal("accepted unusable pin")
		}
	}
}

type rotatingKey struct {
	first, second ssh.Signer
	rotated       atomic.Bool
}

func (r *rotatingKey) current() ssh.Signer {
	if r.rotated.Load() {
		return r.second
	}
	return r.first
}
func (r *rotatingKey) PublicKey() ssh.PublicKey { return r.current().PublicKey() }
func (r *rotatingKey) Sign(src io.Reader, data []byte) (*ssh.Signature, error) {
	defer r.rotated.Store(true)
	return r.current().Sign(src, data)
}

func TestRekey(t *testing.T) {
	r := &rotatingKey{first: sshfixture.Signer(t), second: sshfixture.Signer(t)}
	pin := HostKey{Fingerprint: ssh.FingerprintSHA256(r.first.PublicKey())}
	data := bytes.Repeat(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate(t)}), 16)
	results, seen, n, err := probe(t, pin, []ssh.Signer{r}, "rekey", data, 0, "")
	if err != nil || n != 1 || seen.Fingerprint != ssh.FingerprintSHA256(r.second.PublicKey()) || results[0].Outcome != "host_key_changed" || results[0].Chain != nil {
		t.Fatal(results, seen, n, err)
	}
}

func probe(t *testing.T, pin HostKey, hosts []ssh.Signer, scenario string, data []byte, failAt int, failure string) ([]Result, HostKey, int, error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := sshfixture.Peer{T: t, Scenario: scenario, Data: data}
	done := make(chan struct{})
	go func() { defer close(done); p.Serve(l, hosts...) }()
	defer func() { l.Close(); <-done }()
	timeout := 5 * time.Second
	if failure == "timeout" {
		timeout = time.Second
	}
	ctx, cancel := clock.WithTimeout(t.Context(), timeout)
	defer cancel()
	n := 0
	dial := func(ctx context.Context) (net.Conn, error) {
		n++
		if n != failAt {
			return dialer(l)(ctx)
		}
		switch failure {
		case "drop", "timeout":
			a, b := net.Pipe()
			if failure == "drop" {
				b.Close()
			} else {
				context.AfterFunc(ctx, func() { b.Close() })
			}
			return a, nil
		default:
			return nil, io.ErrUnexpectedEOF
		}
	}
	results, seen, err := Read(ctx, dial, "inventory", pin, sshfixture.Signer(t), []string{"/file.pem"})
	if failure == "timeout" && ctx.Err() != context.DeadlineExceeded {
		t.Fatal("handshake did not reach deadline")
	}
	return results, seen, n, err
}

func TestLaterConnection(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e, err := ssh.NewSignerFromKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	hosts := []ssh.Signer{sshfixture.Signer(t), e, r}
	pin := HostKey{Fingerprint: ssh.FingerprintSHA256(r.PublicKey())}
	data := certificate(t)
	for _, at := range []int{2, 3} {
		for _, failure := range []string{"dial", "drop", "timeout"} {
			t.Run(fmt.Sprint(failure, at), func(t *testing.T) {
				results, seen, n, err := probe(t, pin, hosts, "", data, at, failure)
				if n != at || seen.Fingerprint != "" || err == nil && results[0].Outcome != "unavailable" {
					t.Fatal(n, results, seen, err)
				}
			})
		}
	}
	results, learned, n, err := probe(t, pin, hosts, "", data, 0, "")
	if err != nil || n != 3 || learned.Kind != ssh.KeyAlgoRSA || results[0].Outcome != "observed" {
		t.Fatal(results, learned, n, err)
	}
	if _, seen, n, err := probe(t, learned, hosts[:2], "", data, 2, "dial"); err == nil || n != 2 || seen.Fingerprint != "" {
		t.Fatal("missing kind without a verified replacement")
	}
	// An old server has the pinned key but signs with it only in SHA-1. That is no change.
	old, err := ssh.NewSignerWithAlgorithms(r.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []HostKey{pin, learned} {
		for _, offered := range [][]ssh.Signer{{old}, {hosts[0], old}, {hosts[0], e, old}} {
			results, seen, _, err := probe(t, p, offered, "", data, 0, "")
			if err != nil || seen.Fingerprint != "" || results[0].Outcome != "weak_host_key" {
				t.Fatal(len(offered), results, seen, err)
			}
		}
	}
	// It does not hide the change of a key of another kind.
	gone := HostKey{ssh.FingerprintSHA256(sshfixture.Signer(t).PublicKey()), ssh.KeyAlgoED25519}
	if results, seen, _, err := probe(t, gone, []ssh.Signer{e, old}, "", data, 0, ""); err != nil || seen.Kind != ssh.KeyAlgoECDSA256 || results[0].Outcome != "host_key_changed" {
		t.Fatal(results, seen, err)
	}
	for _, tc := range []struct {
		pin   HostKey
		hosts []ssh.Signer
		want  string
		n     int
		shown ssh.Signer
	}{
		{learned, hosts, "observed", 1, r},
		{HostKey{ssh.FingerprintSHA256(sshfixture.Signer(t).PublicKey()), ssh.KeyAlgoRSA}, hosts, "host_key_changed", 1, r},
		{learned, hosts[:2], "host_key_changed", 2, hosts[0]},
		{pin, hosts[:2], "host_key_changed", 3, hosts[0]},
	} {
		results, seen, n, err := probe(t, tc.pin, tc.hosts, "", data, 0, "")
		if err != nil || n != tc.n || seen.Fingerprint != ssh.FingerprintSHA256(tc.shown.PublicKey()) || results[0].Outcome != tc.want {
			t.Fatal(results, seen, n, err)
		}
	}
}
