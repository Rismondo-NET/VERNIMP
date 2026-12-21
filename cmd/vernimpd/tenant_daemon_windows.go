package main

import (
	"context"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
)

// Windows has no supported tenant service host. Refuse before claiming.
func supervisedProcess() tenantProcess { return nil }

func (serviceAuthority) validStorage(string, app.Config, app.TenantLaunch) bool { return false }

func runTenantSetup(context.Context, []string) error { return errTenantChild }

func runTenantCopy(context.Context, []string) error { return errTenantChild }

func runTenantUpgrade(context.Context, []string) error { return errTenantChild }

func runTenantConversion(context.Context, string, string, *os.File, *os.File) error {
	return errTenantChild
}
