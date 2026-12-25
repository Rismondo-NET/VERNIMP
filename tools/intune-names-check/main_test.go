package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smallstep/scep/x509util"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

func TestTheCheckAgainstTheDouble(t *testing.T) {
	clk := clock.NewFake(clock.Real().Now())
	service := intunedouble.Start(t, clk)
	certificate, secret, err := clientassert.NewCertificate("lab", clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	service.Register(certificate)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	subject := pkix.Name{CommonName: "device", Organization: []string{"Example"}, OrganizationalUnit: []string{"scp_1"}}
	request, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{ChallengePassword: "do-not-print",
		CertificateRequest: x509.CertificateRequest{Subject: subject, DNSNames: []string{"device.example.test"}}}, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	file := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	args := []string{"-request", file("request.der", request)}
	send := append(args, "-send", "-tenant", intunedouble.Tenant, "-client", intunedouble.Client, "-certificate", file("app.pem", []byte(certificate)),
		"-key", file("app.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret.Reveal()})))
	client := &intune.Client{Guard: &netguard.Guard{}, Clock: clk, Test: service.Network()}
	check := func(args []string, want int, fragments ...string) {
		t.Helper()
		var out strings.Builder
		if got := run(t.Context(), args, &out, client); got != want {
			t.Fatalf("exit %d, want %d\n%s", got, want, out.String())
		}
		for _, part := range fragments {
			if !strings.Contains(out.String(), part) {
				t.Errorf("no %q in\n%s", part, out.String())
			}
		}
		if strings.Contains(out.String(), "do-not-print") {
			t.Fatal("the challenge was printed")
		}
	}
	check(nil, 2, "Usage")
	check(append(args, "-send"), 2, "Usage")
	check(args, 0, "changed common name", "missing common name", "changed subject field 2.5.4.10", "changed subject field 2.5.4.11", "missing subject field 2.5.4.11", "added subject field")
	if service.Calls("token") != 0 || service.Calls("validateRequest") != 0 {
		t.Fatal("the list of cases contacted the service")
	}
	service.Expect("do-not-print", intunedouble.Names{Subject: []string{"O=Example", "OU=scp_1", "CN=device"}, SANs: []string{"DNS:device.example.test"}})
	check(send, 0, "SubjectNameMismatch", "note       added DNS name")
	if len(service.Reports()) != 0 {
		t.Fatal("something was reported")
	}
	// A service that compares only the common name, or that refuses for another
	// reason, proves nothing.
	service.Issue("do-not-print", "device")
	check(send, 1, "ACCEPTED   changed subject field 2.5.4.11", "ACCEPTED   added subject field")
	// What stays open after that does not hide it.
	service.Fail("validateRequest names-check-5", 502)
	check(send, 1, "ACCEPTED", "no answer")
	service.Fail("validateRequest names-check-5", 0)
	service.Answer("validateRequest", "ChallengeExpired")
	check(send, 2, "UNDECIDED", "Use a new request")
	// The kinds that this request does not have.
	bare, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{ChallengePassword: "do-not-print",
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: "device"}}}, key)
	if err != nil {
		t.Fatal(err)
	}
	barePath := file("bare.der", bare)
	check([]string{"-request", barePath}, 0, "Not tested: the ID of the VERNIMP profile", "Not tested: a changed other subject field")
	// With -send, a request without a profile ID cannot prove the profile mark, so exit 2 unless a changed name was accepted (exit 1).
	bareSend := []string{"-request", barePath, "-send", "-tenant", intunedouble.Tenant, "-client", intunedouble.Client, "-certificate", filepath.Join(dir, "app.pem"), "-key", filepath.Join(dir, "app.key")}
	service.Answer("validateRequest", "")
	service.Expect("do-not-print", intunedouble.Names{Subject: []string{"CN=device"}})
	check(bareSend, 2, "SubjectNameMismatch", "Not tested: the ID of the VERNIMP profile")
	service.Issue("do-not-print", "device")
	check(bareSend, 1, "ACCEPTED   added subject field", "Not tested: the ID of the VERNIMP profile")
}
