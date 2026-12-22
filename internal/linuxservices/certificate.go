package linuxservices

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
)

// What a certificate reference turned out to be.
const (
	StateRead        = "read"
	StateMissing     = "missing"
	StateUnreadable  = "unreadable"
	StatePassword    = "password_required" // PKCS#12: certificates are encrypted
	StateUnsupported = "unsupported"
	StateEmpty       = "no_certificate"
	StateIssuer      = "issuer_first" // the first certificate is a CA
	StateUnresolved  = "unresolved"   // the path itself is not known
)

const (
	LayoutPEM      = "separate"
	LayoutCombined = "combined"
	LayoutPKCS12   = "pkcs12"
	LayoutJKS      = "jks"
	LayoutNSS      = "nss"
	LayoutUnknown  = "unknown"
)

type material struct {
	state    string
	layout   string
	leaf     *x509.Certificate
	hasKey   bool // the file has a private key block; its contents are not kept
	keyFirst bool
	limited  bool // not read because of a limit
	entries  int
}

// readMaterial finds the first certificate of a file. It passes over private
// key blocks without decoding, returning or keeping them.
func (r *Reader) readMaterial(name string) (material, FileInfo) {
	data, info, err := r.read(name, maxStoreBytes)
	defer clear(data)
	switch {
	case err != nil:
		return material{state: failedState(err), layout: LayoutUnknown, limited: errors.Is(err, errLimit)}, info
	case len(data) >= 4 && binary.BigEndian.Uint32(data) == jksMagic:
		return readJKS(data), info
	case len(data) >= 4 && data[0] == 0x30:
		return readDER(data), info
	}
	return readPEM(data), info
}

func failedState(err error) string {
	if missing(err) {
		return StateMissing
	}
	return StateUnreadable
}

func leafState(cert *x509.Certificate) string {
	if cert.IsCA {
		return StateIssuer
	}
	return StateRead
}

func readPEM(data []byte) material {
	out := material{state: StateEmpty, layout: LayoutPEM}
	var block []byte
	inside := false
	for line := range bytes.Lines(data) {
		text := bytes.TrimSpace(line)
		switch {
		case bytes.HasPrefix(text, []byte("-----BEGIN ")):
			certificate := bytes.Contains(text, []byte(" CERTIFICATE-----")) && !bytes.Contains(text, []byte("REQUEST"))
			inside = out.leaf == nil && certificate
			block = block[:0]
			if bytes.Contains(text, []byte("PRIVATE KEY-----")) {
				out.hasKey = true
				out.keyFirst = out.leaf == nil
			}
			if inside {
				block = append(block, "-----BEGIN CERTIFICATE-----\n"...)
			}
		case bytes.HasPrefix(text, []byte("-----END ")):
			if inside {
				block = append(block, "-----END CERTIFICATE-----\n"...)
				inside = false
				decoded, _ := pem.Decode(block)
				if decoded == nil {
					out.state = StateUnsupported
					return out
				}
				cert, err := x509.ParseCertificate(decoded.Bytes)
				if err != nil {
					out.state = StateUnsupported
					return out
				}
				out.leaf, out.state = cert, leafState(cert)
			}
		case inside:
			if len(block)+len(text) > 256<<10 {
				out.state = StateUnsupported
				return out
			}
			block = append(append(block, text...), '\n')
		}
	}
	if out.hasKey {
		out.layout = LayoutCombined
	}
	return out
}

// readDER accepts a single DER certificate. Any other ASN.1 file is taken for
// PKCS#12, whose certificates need the store password.
func readDER(data []byte) material {
	// The parsed certificate refers to its input, which the caller clears.
	if cert, err := x509.ParseCertificate(bytes.Clone(data)); err == nil {
		return material{state: leafState(cert), layout: LayoutPEM, leaf: cert}
	}
	return material{state: StatePassword, layout: LayoutPKCS12}
}

const jksMagic = 0xFEEDFEED

// readJKS reads the public certificate chain of a Java keystore. In this
// format certificates are stored in the clear. The protected private key is
// skipped by its length and never looked at.
//
// Layout: the JKS keystore serialization of OpenJDK, sun.security.provider.JavaKeyStore.
func readJKS(data []byte) material {
	out := material{state: StateUnsupported, layout: LayoutJKS}
	take := func(n int64) []byte {
		if n < 0 || n > int64(len(data)) {
			return nil
		}
		b := data[:n]
		data = data[n:]
		return b
	}
	number := func() int64 {
		if b := take(4); b != nil {
			return int64(binary.BigEndian.Uint32(b))
		}
		return -1
	}
	text := func() []byte {
		b := take(2)
		if b == nil {
			return nil
		}
		return take(int64(binary.BigEndian.Uint16(b)))
	}
	if number() != jksMagic || number() != 2 {
		return out
	}
	count := number()
	if count < 0 || count > 1024 {
		return out
	}
	out.state = StateEmpty
	for range count {
		kind := number()
		if text() == nil || take(8) == nil {
			return material{state: StateUnsupported, layout: LayoutJKS}
		}
		chain := int64(1)
		if kind == 1 {
			if take(number()) == nil {
				return material{state: StateUnsupported, layout: LayoutJKS}
			}
			chain = number()
			out.entries++
		} else if kind != 2 {
			return material{state: StateUnsupported, layout: LayoutJKS}
		}
		if chain < 0 || chain > 32 {
			return material{state: StateUnsupported, layout: LayoutJKS}
		}
		for i := range chain {
			if text() == nil {
				return material{state: StateUnsupported, layout: LayoutJKS}
			}
			der := take(number())
			if der == nil {
				return material{state: StateUnsupported, layout: LayoutJKS}
			}
			if kind == 1 && i == 0 && out.leaf == nil {
				cert, err := x509.ParseCertificate(bytes.Clone(der))
				if err != nil {
					return material{state: StateUnsupported, layout: LayoutJKS}
				}
				out.leaf, out.state, out.hasKey = cert, leafState(cert), true
			}
		}
	}
	return out
}
