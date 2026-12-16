package main

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/rehearsal"
)

func TestRehearsalCommand(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
	var out bytes.Buffer
	for _, args := range [][]string{{"-config", "other"}, {"-from", "other"}, {"-unauthenticated-archive"}, {"--help"}, {"other"}} {
		err := runRehearsal(t.Context(), args, &out, clk)
		if err == nil || err.Error() != "usage: vernimpd rehearse-restore" || out.Len() != 0 {
			t.Fatal("the offline drill must reject all input without echoing it")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := runRehearsal(ctx, nil, &out, clk); err == nil {
		t.Fatal("cancelled rehearsal returned success")
	}
	var report rehearsal.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Outcome != "cancelled" || report.Stage != "prepare" || len(report.Checks) != 0 {
		t.Fatal("cancelled run claimed observations")
	}
	out.Reset()
	if err := runRehearsal(t.Context(), nil, &out, clk); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Outcome != "passed" || !report.SyntheticOnly || len(report.MissingEvidence) == 0 {
		t.Fatal("missing bounded synthetic report")
	}
}
