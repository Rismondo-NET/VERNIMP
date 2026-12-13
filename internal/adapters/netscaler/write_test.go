package netscaler

import (
	"net/http"
	"testing"
)

func TestWriteAllowlist(t *testing.T) {
	file := fileRow{Name: "vn-" + "0123456789abcdef0123456789abcdef" + ".key", Location: sslDir, Encoding: "BASE64", Content: "YQ=="}
	if !allowedWrite(http.MethodPost, "systemfile", "", file) {
		t.Fatal("versioned SSL upload refused")
	}
	if allowedWrite(http.MethodDelete, "systemfile", "", file) {
		t.Fatal("delete permitted")
	}
	file.Location = "/nsconfig"
	if allowedWrite(http.MethodPost, "systemfile", "", file) {
		t.Fatal("upload escaped the SSL directory")
	}
	if allowedWrite(http.MethodDelete, "systemfile", "", file) {
		t.Fatal("delete permitted")
	}
	if allowedWrite(http.MethodPost, "sslcertkey", "update", certKey{Name: "site", Cert: "../other", Key: "site.key", Format: "PEM", NoDomainCheck: true}) {
		t.Fatal("rollback path escaped the SSL directory")
	}
}
