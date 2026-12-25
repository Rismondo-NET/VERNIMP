// Command intune-names-check asks a real Intune service how it compares the
// names in a request with the ones its SCEP certificate profile expects.
//
// It only calls validateRequest. That call reads: it issues nothing and reports
// nothing. Without -send it contacts nobody and lists what it would ask.
//
// It needs one genuine request of a lab device, with its challenge, and the app
// registration of the lab. It never prints the challenge.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"

	"github.com/smallstep/scep/x509util"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, &intune.Client{Guard: &netguard.Guard{}, Clock: clock.Real()}))
}

const usage = `Usage: intune-names-check -request device.der [-send -tenant ID -client ID -certificate app.pem -key app.key]

  -request      a genuine request (PKCS #10, DER) of a lab device with its Intune challenge
  -send         really ask Microsoft. Without it the cases are only listed
  -certificate  the certificate of the lab app registration, PEM
  -key          its private key, PEM

It tests the common name and the other subject fields, which VERNIMP can leave to
Intune. It says which of them the genuine request does not have.

Exit: 0 every changed name was refused, 1 one was accepted, 2 the check could not decide.
1 counts more than 2.`

func run(ctx context.Context, args []string, out io.Writer, client *intune.Client) int {
	flags := flag.NewFlagSet("intune-names-check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	request, tenant, id := flags.String("request", "", ""), flags.String("tenant", "", ""), flags.String("client", "", "")
	certificate, key, send := flags.String("certificate", "", ""), flags.String("key", "", ""), flags.Bool("send", false, "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *request == "" || *send && (*tenant == "" || *id == "" || *certificate == "" || *key == "") {
		fmt.Fprintln(out, usage)
		return 2
	}
	der, err := os.ReadFile(*request)
	if err != nil {
		fmt.Fprintln(out, "The request cannot be read.")
		return 2
	}
	cases, err := casesOf(der)
	if err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	var app intune.App
	if *send {
		cert, certErr := os.ReadFile(*certificate)
		secret, keyErr := os.ReadFile(*key)
		block, _ := pem.Decode(secret)
		clear(secret)
		if certErr != nil || keyErr != nil || block == nil {
			fmt.Fprintln(out, "The certificate or the key of the app registration cannot be read.")
			return 2
		}
		app = intune.App{Tenant: *tenant, ClientID: *id, CertificatePEM: string(cert), Key: vault.NewSecret(block.Bytes)}
	}
	accepted, undecided := false, false
	// One accepted name is the finding, whatever else stayed open.
	code := func() int {
		switch {
		case accepted:
			return 1
		case undecided:
			return 2
		}
		return 0
	}
	for i, c := range cases {
		if !*send {
			fmt.Fprintf(out, "%2d  %-10s %-34s %s\n", i+1, c.want, c.name, names(c.der))
			continue
		}
		answer := "Success"
		err := client.Validate(ctx, app, fmt.Sprintf("names-check-%d", i+1), c.der)
		var rejected *intune.Rejected
		switch {
		case errors.As(err, &rejected):
			answer = rejected.Code
		case err != nil:
			fmt.Fprintf(out, "%2d  no answer  %s: %v\n", i+1, c.name, err)
			undecided = true
			return code()
		}
		// Only a refusal that names the subject proves that Intune compares it. An expired challenge refuses everything.
		named := strings.HasPrefix(answer, "SubjectName")
		result := "ok"
		switch {
		case c.want == accept && answer != "Success":
			fmt.Fprintf(out, "%2d  UNDECIDED  %-34s %s\n", i+1, c.name, answer)
			fmt.Fprintln(out, "The unchanged names were not accepted, so the other answers would prove nothing. Use a new request.")
			undecided = true
			return code()
		case c.want == refuse && answer == "Success":
			result, accepted = "ACCEPTED", true
		case c.want == refuse && !named:
			result, undecided = "UNDECIDED", true
		case c.want == look:
			result = "note"
		}
		fmt.Fprintf(out, "%2d  %-10s %-34s %-24s %s\n", i+1, result, c.name, answer, names(c.der))
	}
	missing, hasMark := notTested(der)
	for _, what := range missing {
		fmt.Fprintln(out, "Not tested: "+what)
	}
	if *send && !hasMark {
		undecided = true
	}
	return code()
}

// notTested names what VERNIMP relies on and this request cannot show.
func notTested(der []byte) (out []string, hasMark bool) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, false
	}
	marks, others := 0, 0
	for _, a := range csr.Subject.Names {
		switch value, _ := a.Value.(string); {
		case a.Type.String() == oidOU && strings.HasPrefix(value, "scp_"):
			marks++
		case a.Type.String() != oidCN:
			others++
		}
	}
	if csr.Subject.CommonName == "" {
		out = append(out, "a changed common name. The genuine request has none.")
	}
	if marks == 0 {
		out = append(out, "the ID of the VERNIMP profile. The genuine request has no OU with it.")
	}
	if others == 0 {
		out = append(out, "a changed other subject field. The genuine request has none.")
	}
	return out, marks > 0
}

const (
	accept = "accept" // control: the genuine names
	refuse = "refuse" // VERNIMP relies on this
	look   = "look"   // VERNIMP does not rely on it either way
)

type testCase struct {
	name, want string
	der        []byte
}

// Object identifiers of what the cases change.
const (
	oidSAN = "2.5.29.17"
	oidCN  = "2.5.4.3"
	oidOU  = "2.5.4.11"
)

// casesOf derives every request from the genuine one: same challenge, same other
// extensions, a new key.
func casesOf(der []byte) ([]testCase, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, errors.New("the file is not a PKCS #10 request in DER")
	}
	public, ok := csr.PublicKey.(*rsa.PublicKey)
	challenge, err := x509util.ParseChallengePassword(der)
	if !ok || err != nil || challenge == "" {
		return nil, errors.New("the request has no RSA key or no challenge")
	}
	var subject pkix.RDNSequence
	if _, err := asn1.Unmarshal(csr.RawSubject, &subject); err != nil {
		return nil, errors.New("the subject cannot be read")
	}
	var sans []asn1.RawValue
	var others []pkix.Extension
	for _, e := range csr.Extensions {
		if e.Id.String() != oidSAN {
			others = append(others, e)
		} else if _, err := asn1.Unmarshal(e.Value, &sans); err != nil {
			return nil, errors.New("the alternative names cannot be read")
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, public.N.BitLen())
	if err != nil {
		return nil, err
	}
	out := []testCase{{"the genuine request", accept, der}}
	var failed error
	add := func(name, want string, subject pkix.RDNSequence, sans []asn1.RawValue, more ...pkix.Extension) {
		content := x509.CertificateRequest{ExtraExtensions: slices.Concat(others, more)}
		var err error
		if content.RawSubject, err = asn1.Marshal(subject); err == nil && len(sans) != 0 {
			var value []byte
			value, err = asn1.Marshal(sans)
			content.ExtraExtensions = append(content.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: value})
		}
		var made []byte
		if err == nil {
			made, err = x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{CertificateRequest: content, ChallengePassword: challenge}, key)
		}
		failed = errors.Join(failed, err)
		out = append(out, testCase{name, want, made})
	}
	// field returns the subject with another value in one place, or without it.
	field := func(at int, value string) pkix.RDNSequence {
		next := slices.Clone(subject)
		if value == "" {
			return slices.Delete(next, at, at+1)
		}
		next[at] = slices.Clone(next[at])
		next[at][0].Value = value
		return next
	}
	add("the same names with another key", accept, subject, sans)
	for i, set := range subject {
		what := "subject field " + set[0].Type.String()
		if set[0].Type.String() == oidCN {
			what = "common name"
		}
		add("changed "+what, refuse, field(i, "changed"), sans)
		add("missing "+what, refuse, field(i, ""), sans)
		if upper := strings.ToUpper(fmt.Sprint(set[0].Value)); upper != set[0].Value {
			add("capitals in the "+what, look, field(i, upper), sans)
		}
	}
	extra := func(oid asn1.ObjectIdentifier) pkix.RDNSequence {
		return append(slices.Clone(subject), pkix.RelativeDistinguishedNameSET{{Type: oid, Value: "added"}})
	}
	add("added subject field", refuse, extra(asn1.ObjectIdentifier{2, 5, 4, 11}), sans)
	add("added second common name", refuse, extra(asn1.ObjectIdentifier{2, 5, 4, 3}), sans)
	// VERNIMP needs a list for alternative names, so this is only worth knowing.
	add("added DNS name", look, subject, append(slices.Clone(sans), asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("added.example.test")}))
	// Intune is known to let this pass. VERNIMP refuses it by itself.
	add("added account identifier (SID)", look, subject, sans, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2}, Value: []byte{0x30, 0}})
	return out, failed
}

// names shows what a request asks for, never its challenge.
func names(der []byte) string {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return "unreadable"
	}
	out := []string{csr.Subject.String()}
	for _, e := range csr.Extensions {
		var sans []asn1.RawValue
		if e.Id.String() != oidSAN {
			continue
		}
		if _, err := asn1.Unmarshal(e.Value, &sans); err != nil {
			return "unreadable"
		}
		for _, san := range sans {
			var user struct {
				Type  asn1.ObjectIdentifier
				Value string `asn1:"explicit,tag:0,utf8"`
			}
			if _, err := asn1.UnmarshalWithParams(san.FullBytes, &user, "tag:0"); err == nil {
				out = append(out, "UPN:"+user.Value)
				continue
			}
			label := map[int]string{1: "email:", 2: "DNS:", 6: "URI:"}[san.Tag]
			out = append(out, fmt.Sprintf("%s%q", label, san.Bytes))
		}
	}
	return strings.Join(out, " | ")
}
