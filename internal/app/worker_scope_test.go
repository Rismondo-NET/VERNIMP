package app

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestWorkerDNSCellRestrictions(t *testing.T) {
	t.Parallel()
	s, opt := splitSite(t, 2)
	s.cfg.WorkerListen = "127.0.0.1:0"
	var journal bool
	build := func(_ vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
		journal = env.OutstandingChallenges != nil
		return nil, nil
	}
	opt.DNS = dnsprovider.NewRegistry(
		dnsprovider.Definition{ID: "platform", RequiresPlatformIdentity: true, New: build},
		dnsprovider.Definition{ID: "mixed", Fields: []dnsprovider.Field{{Name: "mode", PlatformIdentityValues: []string{"platform"}}}, New: build})
	opt.WorkerDNS = func(*workerchan.Channel, *engine.Engine) dnsprovider.Definition {
		return dnsprovider.Definition{ID: "worker", New: build}
	}
	a, err := New(t.Context(), s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	if len(a.splitCells) != 2 {
		t.Fatal("expected both cells")
	}
	for _, b := range a.splitCells {
		reg := b.Service.DNS
		if reg != b.Issuer.DNS || b.Service.Workers == nil {
			t.Fatal("worker wiring")
		}
		worker, err := reg.Lookup("worker")
		splitCheck(t, err)
		journal = false
		_, err = worker.New(vault.SecretString("{}"), dnsprovider.Env{})
		splitCheck(t, err)
		if !journal {
			t.Error("worker challenge journal absent", b.Default)
		}
		if _, err = reg.Lookup("platform"); (err == nil) != b.Default {
			t.Error("wrong platform provider scope", b.Default)
		}
		mixed, err := reg.Lookup("mixed")
		splitCheck(t, err)
		_, err = mixed.New(vault.SecretString(`{"mode":"platform"}`), dnsprovider.Env{})
		if b.Default && err != nil || !b.Default && !errors.Is(err, dnsprovider.ErrPlatformIdentity) {
			t.Error("wrong credential scope", b.Default)
		}
		journal = false
		_, err = mixed.New(vault.SecretString(`{"mode":"own"}`), dnsprovider.Env{})
		splitCheck(t, err)
		if !journal {
			t.Error("challenge journal absent", b.Default)
		}
	}
}
