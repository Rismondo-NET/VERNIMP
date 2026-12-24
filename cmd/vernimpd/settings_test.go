package main

import (
	"io"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// The commands refuse everyone but root, and tests do not run as root on
// Linux. These are the calls the commands make after that check.

func loadConfig(t *testing.T, path string) app.Config {
	t.Helper()
	cfg, err := app.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func showSettings(t *testing.T, cfg app.Config, out io.Writer) error {
	return app.ShowSettings(t.Context(), cfg, clock.Real(), out)
}

func resetSetting(t *testing.T, cfg app.Config, key string, out io.Writer) error {
	return app.ResetSetting(t.Context(), cfg, clock.Real(), "cli:test", key, out)
}
