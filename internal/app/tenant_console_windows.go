package app

import (
	"context"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func conversionHostReady(string) string { return "managed_service_required" }
func sendConsoleOrder(context.Context, clock.Clock, updates.Request, []byte) string {
	return "managed_service_required"
}
