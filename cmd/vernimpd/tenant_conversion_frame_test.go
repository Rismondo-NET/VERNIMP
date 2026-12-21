package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func conversionTestField(data []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...)
}

func TestConversionRequest(t *testing.T) {
	_, _, launch := supervisorFixture(t)
	launch.Enrollment = [32]byte{}
	req := conversionRequest{Launch: launch, Admin: store.NewID("usr"), Name: "Test", Cold: t.TempDir()}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	good := conversionTestField(raw)
	r := bytes.NewReader(append(bytes.Clone(good), 42))
	if got, err := conversionHeader(r); err != nil || got != req || r.Len() != 1 {
		t.Fatal("request boundary")
	}
	for name, b := range map[string][]byte{
		"empty": nil, "incomplete": good[:len(good)-1], "zero": conversionTestField(nil),
		"long":      binary.BigEndian.AppendUint32(nil, maxTenantLaunch+1),
		"duplicate": conversionTestField(append([]byte("{\"Admin\":\"other\","), raw[1:]...)),
		"trailing":  conversionTestField(append(bytes.Clone(raw), 10)),
		"unknown":   conversionTestField(append([]byte("{\"Secret\":false,"), raw[1:]...)),
		"version":   conversionTestField(bytes.Replace(raw, []byte(`"Version":"`), []byte(`"Version":"bad`), 1)),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := conversionHeader(bytes.NewReader(b)); err != errTenantChild || got != (conversionRequest{}) {
				t.Fatal("accepted invalid request")
			}
		})
	}
}

func conversionTestPlan(t *testing.T) splitrecovery.Plan {
	t.Helper()
	schema, err := store.LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	return splitrecovery.Plan{IntentRef: splitrecovery.IntentRef{AttemptID: store.NewID("split"), InstallationID: store.NewID("inst"), ApprovalID: store.NewID("apv")},
		CellInstanceID: store.NewID("inst"), TenantID: store.NewID("tenant"), TenantName: "Test", AdminID: store.NewID("usr"),
		ServerVersion: "0.1.37", SchemaVersion: schema, H0: audit.Head{Seq: 6, Rows: 6, Hash: strings.Repeat("a", 64)},
		ProjectionSHA256: strings.Repeat("b", 64), PreviewMS: 1000, DeadlineMS: 61000}
}

func TestConversionChallenge(t *testing.T) {
	p := conversionTestPlan(t)
	digest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	body, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	ack := conversionTestField([]byte(digest))
	fresh := []byte(store.NewID("test"))
	ok := append(bytes.Clone(ack), conversionTestField(fresh)...)
	var out bytes.Buffer
	secret, err := conversionConfirmation(t.Context(), bytes.NewReader(ok), &out, p)
	defer secret.Zero()
	if err != nil || !bytes.Equal(secret.Reveal(), fresh) || !bytes.Equal(out.Bytes(), append(body, 10)) {
		t.Fatal("incorrect confirmation")
	}
	wrong := bytes.Clone(ok)
	wrong[4] ^= 1
	for name, b := range map[string][]byte{
		"cancelled": ok, "wrong": wrong, "missing": nil, "no password": ack, "short": ok[:len(ok)-1],
		"too long": append(bytes.Clone(ack), binary.BigEndian.AppendUint32(nil, 4097)...),
		"suffix":   append(bytes.Clone(ok), 10),
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if name == "cancelled" {
				cancel()
			}
			var out bytes.Buffer
			r := bytes.NewReader(b)
			got, err := conversionConfirmation(ctx, r, &out, p)
			defer got.Zero()
			if err != errTenantChild || !got.IsZero() {
				t.Fatal("invalid confirmation")
			}
			if name == "wrong" && r.Len() != len(ok)-len(ack) {
				t.Fatal("password read before confirmation")
			}
			if name == "cancelled" && out.Len() != 0 {
				t.Fatal("cancelled preview")
			}
		})
	}
}
