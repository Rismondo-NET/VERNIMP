package leafnames

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"slices"
	"testing"
)

func TestNamesStayWithTheLeaf(t *testing.T) {
	c := &x509.Certificate{Subject: pkix.Name{CommonName: "person@example.test"}, EmailAddresses: []string{"test@example.test"}, DNSNames: []string{"bad_name.test", "user@example.test", "<script>", "ſ.test", "a..test"}}
	if FromCertificate(c) != nil {
		t.Fatal("exposed an invalid name")
	}
	c.Subject.CommonName = "Gateway 1"
	c.DNSNames = append(c.DNSNames, "MAIN.example.test", "main.example.test", "*.example.test", "intranet")
	n := FromCertificate(c)
	if n.CommonName != "Gateway 1" || !slices.Equal(n.DNSNames, []string{"main.example.test", "*.example.test", "intranet"}) || n.MoreDNSNames {
		t.Fatal(n)
	}
	for i := 0; i < 14; i++ {
		c.DNSNames = append(c.DNSNames, fmt.Sprintf("g%d.example.test", i))
	}
	if n = FromCertificate(c); len(n.DNSNames) != 16 || !n.MoreDNSNames {
		t.Fatal(n)
	}
}
