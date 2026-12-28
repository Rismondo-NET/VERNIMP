// Package sshfiles reads explicitly named public certificate files over SFTP.
// Draining channel requests handles malformed exit notifications. It cannot
// guarantee termination of x/crypto/ssh transport goroutines after malformed
// lower-level SSH packets during a flood (observed with v0.60.0).
package sshfiles

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"golang.org/x/crypto/ssh"
)

func ValidPath(p string) bool { return PathError(p) == "" }

func PathError(p string) string {
	switch {
	case len(p) > 448:
		return "use at most 448 bytes"
	case p == "/" || !path.IsAbs(p) || path.Clean(p) != p:
		return "use an absolute file path without empty, . or .. segments"
	case !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl):
		return "use valid text without control characters"
	case strings.ContainsAny(p, "*?[]{}\\"):
		return "remove patterns and backslashes"
	}
	for i, s := range strings.Split(strings.ToLower(p), "/") {
		if i == 1 && (s == "proc" || s == "sys" || s == "dev") {
			return "choose a file outside /proc, /sys and /dev"
		}
		if s == "key.pem" || strings.HasPrefix(s, "privkey") || strings.HasPrefix(s, "id_") || strings.HasPrefix(s, "ssh_host_") {
			return "choose a public certificate file without a key name"
		}
		for _, suffix := range []string{".key", ".pfx", ".p12", ".jks", "-key.pem", ".key.pem", "_key.pem", ".p8", ".ppk", ".keystore"} {
			if strings.HasSuffix(s, suffix) {
				return "choose a public certificate file without a key or keystore suffix"
			}
		}
	}
	return ""
}

type HostKey struct{ Fingerprint, Kind string }

func kinds() []string {
	return []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA}
}

func Pin(line string) HostKey {
	line = strings.TrimSpace(line)
	if len(line) > 16384 || strings.ContainsAny(line, "\r\n") {
		return HostKey{}
	}
	if raw, ok := strings.CutPrefix(line, "SHA256:"); ok {
		b, e := base64.RawStdEncoding.Strict().DecodeString(raw)
		if e == nil && len(b) == 32 {
			return HostKey{Fingerprint: line}
		}
		return HostKey{}
	}
	k, _, opts, _, e := ssh.ParseAuthorizedKey([]byte(line))
	if e != nil || len(opts) != 0 || !slices.Contains(kinds(), k.Type()) || strings.Fields(line)[0] != k.Type() {
		return HostKey{}
	}
	return HostKey{ssh.FingerprintSHA256(k), k.Type()}
}

type Result struct {
	Outcome string
	Chain   []*x509.Certificate
}

func parse(data []byte) Result {
	defer clear(data)
	bad := Result{Outcome: "not_a_certificate"}
	if bytes.Contains(data, []byte("PRIVATE KEY-----")) {
		return Result{Outcome: "contains_private_key"}
	}
	if !bytes.Contains(data, []byte("-----BEGIN ")) {
		der := bytes.Clone(data)
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			clear(der)
			return bad
		}
		return Result{"observed", []*x509.Certificate{cert}}
	}
	var chain []*x509.Certificate
	for rest := bytes.TrimSpace(data); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) || len(chain) >= 32 {
			return bad
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN ")) != 1 {
			return bad
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return bad
		}
		chain = append(chain, cert)
		rest = bytes.TrimSpace(next)
	}
	return Result{"observed", chain}
}

// Read asks for the pinned kind alone when known. A bare fingerprint can
// match any supported key. Offer all remaining kinds together so a server
// with just one key needs only one connection to match.
func Read(ctx context.Context, dial func(context.Context) (net.Conn, error), user string, pin HostKey, key ssh.Signer, paths []string) ([]Result, HostKey, error) {
	remaining := kinds()
	var first HostKey
	var mismatch []Result
	tryPinned := pin.Kind != ""
	for len(remaining) > 0 {
		offered := remaining
		if tryPinned {
			offered = []string{pin.Kind}
		}
		var algorithms []string
		for _, kind := range offered {
			if kind == ssh.KeyAlgoRSA {
				algorithms = append(algorithms, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512)
			} else {
				algorithms = append(algorithms, kind)
			}
		}
		conn, err := dial(ctx)
		if err != nil {
			return nil, HostKey{}, err
		}
		results, seen, noCommon := read(ctx, conn, user, pin.Fingerprint, key, algorithms, paths)
		if noCommon {
			// The pinned RSA key can still be there. Without a signature that is
			// accepted, nobody can tell, so this is neither a match nor a change.
			if seen.sha1RSA && slices.Contains(offered, ssh.KeyAlgoRSA) && (pin.Kind == "" || pin.Kind == ssh.KeyAlgoRSA) {
				for i := range results {
					results[i] = Result{Outcome: "weak_host_key"}
				}
				return results, HostKey{}, nil
			}
			if tryPinned {
				// The pinned kind disappeared. Obtain a verified replacement fingerprint.
				remaining = slices.DeleteFunc(remaining, func(k string) bool { return k == pin.Kind })
				tryPinned = false
				continue
			}
			if first.Fingerprint != "" {
				return mismatch, first, nil
			}
		}
		if seen.Fingerprint == "" || pin.Kind != "" || seen.matched {
			return results, seen.HostKey, nil
		}
		if first.Fingerprint == "" {
			first, mismatch = seen.HostKey, results
		}
		remaining = slices.DeleteFunc(remaining, func(k string) bool { return k == seen.Kind })
	}
	return mismatch, first, nil
}

type handshake struct {
	HostKey
	matched bool
	// The server signs with its RSA key, but only with SHA-1.
	sha1RSA bool
}

// read owns conn. Closing the transport unblocks both handshake and channel I/O.
// Only fixed outcomes cross this boundary, never peer-supplied diagnostics.
func read(ctx context.Context, conn net.Conn, user, pin string, key ssh.Signer, hostKeys, paths []string) (results []Result, presented handshake, noCommon bool) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	fail := func(code string) ([]Result, handshake, bool) {
		for range paths {
			results = append(results, Result{Outcome: code})
		}
		return results, presented, noCommon
	}
	var latest atomic.Value
	var matched atomic.Bool
	// A rekey during a read must also invalidate the whole check.
	defer func() {
		presented.matched = matched.Load()
		if k, ok := latest.Load().(HostKey); ok && k.Fingerprint != pin {
			presented.HostKey = k
			for i := range results {
				results[i] = Result{Outcome: "host_key_changed"}
			}
		}
	}()
	alg := ssh.SupportedAlgorithms()
	cfg := &ssh.ClientConfig{
		Config: ssh.Config{KeyExchanges: alg.KeyExchanges, Ciphers: alg.Ciphers, MACs: alg.MACs},
		User:   user, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyAlgorithms: hostKeys,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(k)
			latest.Store(HostKey{fp, k.Type()})
			if fp != pin {
				return errors.New("host key changed")
			}
			matched.Store(true)
			return nil
		}}
	c, ch, r, e := ssh.NewClientConn(conn, conn.RemoteAddr().String(), cfg)
	presented.HostKey, _ = latest.Load().(HostKey)
	if e != nil {
		if presented.Fingerprint == "" {
			var negotiation *ssh.AlgorithmNegotiationError
			noCommon = errors.As(e, &negotiation) && negotiation.What == "host key"
			presented.sha1RSA = noCommon && slices.Contains(negotiation.RequestedAlgorithms, ssh.KeyAlgoRSA)
			return fail("unavailable")
		}
		if presented.Fingerprint != pin {
			return fail("host_key_changed")
		}
		return fail("login_failed")
	}
	client := ssh.NewClient(c, ch, r)
	defer client.Close()
	channel, incoming, e := client.OpenChannel("session", nil)
	if e != nil {
		return fail("subsystem_failed")
	}
	// Session.wait can stop consuming requests on a malformed exit-status.
	// Keep draining until disconnect so the SSH packet loop can observe Close.
	go func() {
		defer processwork.Contain(ctx, nil)
		ssh.DiscardRequests(incoming)
	}()
	if ok, e := channel.SendRequest("subsystem", true, []byte("\x00\x00\x00\x04sftp")); e != nil || !ok {
		return fail("subsystem_failed")
	}
	s := stream{in: channel, out: channel}
	if _, code := s.request(1, 2, u32(3)); code != "" {
		return fail(code)
	}
	for _, p := range paths {
		results = append(results, s.read(p))
	}
	return results, presented, noCommon
}
