package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/rehearsal"
)

func runRehearsal(ctx context.Context, args []string, out io.Writer, clk clock.Clock) error {
	if len(args) != 0 {
		return errors.New("usage: vernimpd rehearse-restore")
	}
	r := rehearsal.Run(ctx, clk, version)
	if err := json.NewEncoder(out).Encode(r); err != nil {
		return errors.New("could not write the synthetic restore report")
	}
	if r.Outcome != "passed" {
		return errors.New("synthetic restore rehearsal did not complete successfully")
	}
	return nil
}
