package f5

import (
	"net/http"
	"strings"
	"testing"
)

func TestWriteAllowlist(t *testing.T) {
	path := profilePath("Tenant", "site")
	body := profilePatch{Pairs: []pair{{Name: "default", Cert: "/Tenant/site.crt", Key: "/Tenant/site.key"}}}
	if !allowedWrite(http.MethodPatch, path, "Tenant", body) {
		t.Fatal("same-partition profile patch refused")
	}
	if allowedWrite(http.MethodPatch, profilePath("Other", "site"), "Tenant", body) {
		t.Fatal("write to another partition permitted")
	}
	if allowedWrite(http.MethodPatch, path, "Tenant", profilePatch{Pairs: []pair{{Name: "default", Cert: "/Other/site.crt", Key: "/Tenant/site.key"}}}) {
		t.Fatal("reference to another tenant permitted")
	}
	if allowedWrite(http.MethodPost, "/mgmt/tm/util/bash", "Tenant", struct{}{}) {
		t.Fatal("command runner permitted")
	}
}

func TestF5RefusesUnsupportedLegacyOCSPEntry(t *testing.T) {
	row := pair{Name: "default", Cert: "/Tenant/site.crt", Key: "/Tenant/site.key", Chain: "none", LegacyOCSP: "/Tenant/legacy"}
	if normalized(row).valid("Tenant") || allowedWrite(http.MethodPatch, profilePath("Tenant", "site"), "Tenant", profilePatch{Pairs: []pair{row}}) {
		t.Fatal("BIG-IP accepted a profile entry with unsupported legacy OCSP settings")
	}
}

func TestF5InstallAllowlistChecksBodyPartition(t *testing.T) {
	body := installBody{Command: "install", Name: "vn-" + strings.Repeat("a", 64) + ".crt", Partition: "Tenant",
		Source: uploadDir + "vn-upload-" + strings.Repeat("a", 64) + ".crt"}
	if !allowedWrite(http.MethodPost, cryptoCert, "Tenant", body) {
		t.Fatal("valid install refused")
	}
	body.Partition = "Other"
	if allowedWrite(http.MethodPost, cryptoCert, "Tenant", body) {
		t.Fatal("install in a different partition permitted")
	}
}
