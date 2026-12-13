package awsacm

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
)

func TestSTSExternalIDLength(t *testing.T) {
	for _, tt := range []struct {
		length  int
		allowed bool
	}{{1, false}, {2, true}, {1001, true}, {1224, true}, {1225, false}} {
		if got := validExternalID(strings.Repeat("x", tt.length)); got != tt.allowed {
			t.Errorf("external ID length %d accepted = %v, want %v", tt.length, got, tt.allowed)
		}
	}
}

func TestCloudFrontProfileRequiresNVirginia(t *testing.T) {
	a := New(nil)
	config := map[string]string{regionField: "us-west-2", accountField: "111122223333", serviceField: "cloudfront"}
	if _, err := a.CheckConnection(config); err == nil {
		t.Fatal("CloudFront was accepted outside us-east-1")
	}
	config[regionField] = "us-east-1"
	if _, err := a.CheckConnection(config); err != nil {
		t.Fatal(err)
	}
}

func TestACMImportAllowlist(t *testing.T) {
	target := adapters.Target{Config: map[string]string{
		regionField: "us-east-1", accountField: "111122223333",
	}}
	host := "acm.us-east-1.amazonaws.com"
	arn := "arn:aws:acm:us-east-1:111122223333:certificate/91228a40-ad89-4ce0-9f6c-07009fc8fdfb"
	payload := importInput{ARN: arn, Certificate: []byte("public cert"), PrivateKey: []byte("synthetic")}
	if !allowACM(target, host, http.MethodPost, "/", importCertificate, payload) {
		t.Fatal("documented re-import is refused")
	}
	for _, check := range []struct {
		host, method, path, action string
	}{
		{host, http.MethodPost, "/", "DeleteCertificate"},
		{host, http.MethodPost, "/", "AddTagsToCertificate"},
		{host, http.MethodPost, "/other", importCertificate},
		{host, http.MethodGet, "/", importCertificate},
		{"acm.us-west-2.amazonaws.com", http.MethodPost, "/", importCertificate},
		{"sts.us-east-1.amazonaws.com", http.MethodPost, "/", importCertificate},
	} {
		if allowACM(target, check.host, check.method, check.path, check.action, payload) {
			t.Errorf("allowed operation outside the import boundary: %s %s", check.host, check.action)
		}
	}
	payload.ARN = "arn:aws:acm:us-east-1:999988887777:certificate/91228a40-ad89-4ce0-9f6c-07009fc8fdfb"
	if allowACM(target, host, http.MethodPost, "/", importCertificate, payload) {
		t.Fatal("allowed re-import across the declared account")
	}
}
