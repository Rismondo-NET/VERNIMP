package app

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func tenantLaunchForTest(s splitRuntimeStore, version string) TenantLaunch {
	return TenantLaunch{Version: version, Installation: s.Origin.Installation, Attempt: s.Origin.Attempt, State: s.Origin.State,
		Records: s.Records, External: s.External, Enrollment: s.Enrollment}
}

func runTenantServiceChild(t *testing.T, input *json.Decoder) {
	t.Helper()
	var in struct {
		Launch        TenantLaunch
		Database, Key string
		NowMS         int64
	}
	splitCheck(t, input.Decode(&in))
	s := newSite(t)
	cfg := s.cfg
	cfg.Database, cfg.KEKFile = in.Database, in.Key
	cfg.Listen = "127.0.0.1:0"
	opt := constructionOptions(s)
	opt.Clock = clock.NewFake(time.UnixMilli(in.NowMS))
	opt.Version = in.Launch.Version
	bind := func(string, string) (net.Listener, error) {
		t.Fatal("refusal bound a listener")
		return nil, tenancy.ErrUnavailable
	}
	reject := func(launch TenantLaunch, o Options) {
		if got, reload, err := launch.Serve(t.Context(), cfg, o, bind); got != [32]byte{} || reload || !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatal("invalid launch accepted")
		}
	}
	wrong := in.Launch
	wrong.First = in.Launch.State
	reject(wrong, opt)
	wrong = in.Launch
	wrong.Version += ".other"
	reject(wrong, opt)
	wrong = in.Launch
	wrong.Enrollment[0] ^= 1
	reject(wrong, opt)
	wrong = in.Launch
	wrong.Previous = [32]byte{}
	reject(wrong, opt)
	bad := opt
	bad.ManagedUpdates = true
	reject(in.Launch, bad)
	ctx, cancel := clock.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	started := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-started:
			cancel()
		}
	}()
	calls := 0
	result, reload, err := in.Launch.Serve(ctx, cfg, opt, func(network, address string) (net.Listener, error) {
		calls++
		var ok bool
		if calls != 1 || network != "tcp" || address != cfg.Listen || json.NewEncoder(os.Stdout).Encode(in.Launch.Previous) != nil ||
			input.Decode(&ok) != nil || !ok {
			return nil, tenancy.ErrUnavailable
		}
		listener, err := net.Listen(network, address)
		if err != nil {
			return nil, err
		}
		return &splitListener{Listener: listener, started: started}, nil
	})
	splitCheck(t, err)
	if result == [32]byte{} || reload || calls != 1 {
		t.Fatal("unconfirmed generation")
	}
	select {
	case <-started:
	default:
		t.Fatal("listener never entered accept")
	}
	splitCheck(t, json.NewEncoder(os.Stdout).Encode(result))
}
