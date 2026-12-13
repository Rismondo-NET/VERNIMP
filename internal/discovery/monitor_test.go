package discovery

import (
	"bufio"
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestPostgreSQLStartTLSUsesTheSSLRequest(t *testing.T) {
	var sent bytes.Buffer
	if err := postgresqlStartTLS(&sent, bufio.NewReader(strings.NewReader("S"))); err != nil {
		t.Fatal(err)
	}
	if want := []byte{0, 0, 0, 8, 4, 210, 22, 47}; !bytes.Equal(sent.Bytes(), want) {
		t.Fatalf("SSL request = %x, want %x", sent.Bytes(), want)
	}
	if err := postgresqlStartTLS(&sent, bufio.NewReader(strings.NewReader("N"))); !errors.Is(err, errNegotiation) {
		t.Fatalf("refused SSL request returned %v", err)
	}
}

func TestXMPPStartTLSUsesStreamNameAndRequiresOffer(t *testing.T) {
	const stream = `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>`
	const offer = `<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>`
	const proceed = `<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`
	var sent strings.Builder
	if err := xmppStartTLS(&sent, bufio.NewReader(strings.NewReader(stream+offer+proceed)), "xmpp.example"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sent.String(), "to='xmpp.example'") ||
		!strings.HasSuffix(sent.String(), "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>") {
		t.Fatalf("unexpected XMPP preface %q", sent.String())
	}
	sent.Reset()
	if err := xmppStartTLS(&sent, bufio.NewReader(strings.NewReader(stream+`<stream:features/>`+proceed)), "xmpp.example"); !errors.Is(err, errNegotiation) {
		t.Fatalf("server without a TLS offer returned %v", err)
	}
	if strings.Contains(sent.String(), "<starttls ") {
		t.Fatal("sent STARTTLS when it was not offered")
	}
}
