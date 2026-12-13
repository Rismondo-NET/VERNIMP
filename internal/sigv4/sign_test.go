package sigv4

import (
	"net/http"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestIAMListUsersVector(t *testing.T) {
	// Published AWS General Reference ListUsers example, with the input
	// parameters in reverse order to exercise canonical query sorting.
	req, err := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Version=2010-05-08&Action=ListUsers", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	credentials := Credentials{AccessKeyID: vault.SecretString("AKIDEXAMPLE"), SecretAccessKey: vault.SecretString("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")}
	if err := Sign(req, nil, "us-east-1", "iam", at, credentials); err != nil {
		t.Fatal(err)
	}
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if req.Header.Get("Authorization") != want {
		t.Fatal("signature differs from the AWS IAM example")
	}
}
