package entraid_test

import (
	"context"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

// Anyone may start a sign-in and go away again. That caller leaving must not be
// remembered as the provider being out of reach for everybody after them.
func TestACallerThatLeavesDoesNotMakeTheProviderUnreachable(t *testing.T) {
	clk := clock.NewFake(time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC))
	d := entradouble.Start(t, clk, entradouble.Options{})
	c := &entraid.Client{Guard: &netguard.Guard{LoopbackForTests: true}, Clock: clk, Test: d.Network()}
	gone, leave := context.WithCancel(context.Background())
	leave()
	if err := c.Reach(gone, entradouble.Tenant); err != nil {
		t.Fatalf("the caller that left: %v", err)
	}
	if err := c.Reach(context.Background(), entradouble.Tenant); err != nil {
		t.Fatalf("the next caller: %v", err)
	}
}

// One request for the keys that does not come back must not hold up those who
// have what they need.
func TestASlowKeyRequestDoesNotHoldUpOtherSignIns(t *testing.T) {
	clk := clock.NewFake(time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC))
	d := entradouble.Start(t, clk, entradouble.Options{})
	c := &entraid.Client{Guard: &netguard.Guard{LoopbackForTests: true}, Clock: clk, Test: d.Network()}
	if err := c.Reach(context.Background(), entradouble.Tenant); err != nil {
		t.Fatal(err)
	}
	// The keys are due again, and still good.
	clk.Advance(2 * time.Hour)
	asked, answer := make(chan struct{}), make(chan struct{})
	d.Set(entradouble.Faults{HoldKeys: func() {
		close(asked)
		<-answer
	}})
	slow := make(chan error, 1)
	go func() { slow <- c.Reach(context.Background(), entradouble.Tenant) }()
	<-asked
	// Asked while the request is held: a caller that waited for it would come
	// back only once it had timed out, and with its failure.
	if err := c.Reach(context.Background(), entradouble.Tenant); err != nil {
		t.Errorf("another sign-in: %v", err)
	}
	close(answer)
	if err := <-slow; err != nil {
		t.Errorf("the slow one: %v", err)
	}
	if keys, _ := d.Counts(); keys != 2 {
		t.Errorf("the keys were read %d times", keys)
	}
}
