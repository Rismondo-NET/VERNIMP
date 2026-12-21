package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The maintenance controller owns the stopped installation and both private
// pipes. Neither the session nor the password belongs in a launch record.
type conversionRequest struct {
	Launch            app.TenantLaunch
	Admin, Name, Cold string
	UsedLocal         bool
}

func conversionField(r io.Reader, limit uint32) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, errTenantChild
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > limit {
		return nil, errTenantChild
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		clear(data)
		return nil, errTenantChild
	}
	return data, nil
}

func conversionHeader(r io.Reader) (conversionRequest, error) {
	var request conversionRequest
	b, err := conversionField(r, maxTenantLaunch)
	if err != nil {
		return conversionRequest{}, errTenantChild
	}
	defer clear(b)
	if json.Unmarshal(b, &request) != nil {
		return conversionRequest{}, errTenantChild
	}
	body, err := json.Marshal(request)
	l := request.Launch
	if err != nil || !bytes.Equal(body, b) || l.Version != version || l.Enrollment != [32]byte{} || l.First == "" || l.Previous != [32]byte{} ||
		l.Installation == "" || request.Admin == "" || request.Name == "" || request.Cold == "" {
		return conversionRequest{}, errTenantChild
	}
	return request, nil
}

func conversionConfirmation(ctx context.Context, in io.Reader, out io.Writer, plan splitrecovery.Plan) (vault.Secret, error) {
	body, err := plan.Canonical()
	digest, e := plan.Digest()
	if err != nil || e != nil || ctx.Err() != nil {
		return vault.Secret{}, errTenantChild
	}
	// Only the canonical reviewable plan goes out. Require an explicit
	// confirmation of this exact plan before accepting the password.
	if n, err := out.Write(append(body, '\n')); err != nil || n != len(body)+1 {
		return vault.Secret{}, errTenantChild
	}
	got, err := conversionField(in, 64)
	defer clear(got)
	if err != nil || !bytes.Equal(got, []byte(digest)) {
		return vault.Secret{}, errTenantChild
	}
	password, err := conversionField(in, 4096)
	defer clear(password)
	if err != nil {
		return vault.Secret{}, errTenantChild
	}
	var extra [1]byte
	defer clear(extra[:])
	if n, err := in.Read(extra[:]); n != 0 || err != io.EOF || ctx.Err() != nil {
		return vault.Secret{}, errTenantChild
	}
	return vault.NewSecret(password), nil
}
