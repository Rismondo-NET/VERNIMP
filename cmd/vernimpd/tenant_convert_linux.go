package main

import (
	"context"
	"os"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func runTenantConversion(ctx context.Context, config, dir string, in, out *os.File) error {
	if !tenantPipes(ctx, config, in, out) {
		return errTenantChild
	}
	scope, cancel := clock.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	stop := context.AfterFunc(scope, func() { _ = in.Close(); _ = out.Close() })
	defer stop()
	request, err := conversionHeader(in)
	if err != nil {
		return errTenantChild
	}
	token, err := conversionField(in, 4096)
	defer clear(token)
	if err != nil {
		return errTenantChild
	}
	deadline, _ := scope.Deadline()
	conversion := app.LocalConversion{Admin: request.Admin, Name: request.Name, Cold: request.Cold, UsedLocal: request.UsedLocal, Source: "127.0.0.1", Deadline: deadline}
	return withAuthority(scope, config, dir, func(a serviceAuthority) error {
		return a.convertTenantLocal(scope, config, request.Launch, conversion, string(token), func(p splitrecovery.Plan) (vault.Secret, error) {
			return conversionConfirmation(scope, in, out, p)
		})
	})
}
