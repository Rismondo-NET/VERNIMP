package truenas

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

var (
	create   = operation{"certificate.create", http.MethodPost, "/certificate"}
	selectUI = operation{"system.general.update", http.MethodPut, "/system/general"}
	restart  = operation{"system.general.ui_restart", http.MethodPost, "/system/general/ui_restart"}
)

type job struct {
	ID            int
	Method, State string
}

func (c *client) jobs(ctx context.Context, id int) ([]job, error) {
	op := operation{"core.get_jobs", http.MethodGet, "/core/get_jobs?method=certificate.create"}
	filter := []any{"method", "=", create.rpc}
	if id != 0 {
		op.path = "/core/get_jobs?id=" + strconv.Itoa(id)
		filter = []any{"id", "=", id}
	}
	var list []job
	err := c.call(ctx, op, []any{[]any{filter}, map[string]any{"select": []string{"id", "method", "state"}}}, &list)
	if err != nil {
		return nil, err
	}
	if list == nil || id != 0 && len(list) != 1 {
		return nil, failure(op.rpc, false)
	}
	for _, j := range list {
		if j.ID <= 0 || j.Method != create.rpc || id != 0 && j.ID != id {
			return nil, failure(op.rpc, false)
		}
	}
	return list, nil
}

// certificate.create queues a job. A lost acknowledgement must not cause
// another POST while an earlier create is still running. Jobs can contain
// secrets in arguments or results, so never use them for correlation.
func (a *Adapter) Import(ctx context.Context, t adapters.Target, r adapters.Request, name string) error {
	intended, err := objectName(r)
	if err != nil || intended != name {
		return remote.Errorf(remote.Terminal, "invalid TrueNAS import name or certificate")
	}
	key, err := pki.ParsePKCS8(r.Key)
	if err != nil || pki.KeyMatchesCertificate(key, r.Bundle.Leaf) != nil {
		return remote.Errorf(remote.Terminal, "TrueNAS requires the private key for this certificate")
	}
	c, err := a.connect(ctx, t)
	if err != nil {
		return err
	}
	defer c.close()
	active, err := c.jobs(ctx, 0)
	if err != nil {
		return err
	}
	for _, j := range active {
		switch j.State {
		case "SUCCESS", "FAILED", "ABORTED":
		default:
			return remote.Errorf(remote.Retryable, "waiting for an earlier TrueNAS certificate import to settle")
		}
	}
	s, err := c.inventory(ctx, false)
	if err != nil {
		return err
	}
	if s.objects[name] != nil {
		return nil
	}
	payload := map[string]string{"create_type": "CERTIFICATE_CREATE_IMPORTED", "name": name, "certificate": string(r.Bundle.PEM()), "privatekey": string(r.Key.Reveal())}
	var id int
	err = c.call(ctx, create, []any{payload}, &id)
	if err != nil {
		return err
	}
	if id <= 0 {
		return failure(create.rpc, true)
	}
	list, err := c.jobs(ctx, id)
	if err != nil {
		return failure(create.rpc, true)
	}
	switch list[0].State {
	case "FAILED", "ABORTED":
		return remote.Errorf(remote.Terminal, "the TrueNAS import job failed. Check certificate compatibility and API permissions")
	case "SUCCESS":
		// The job result is not proof of installation. Read the stored leaf.
		s, err = c.inventory(ctx, false)
		if err == nil && s.objects[name] != nil {
			return nil
		}
	}
	// The engine re-reads both the object and outstanding work on retry.
	return remote.Errorf(remote.Unknown, "TrueNAS import is awaiting certificate read-back")
}

func (a *Adapter) ChainPresent(ctx context.Context, t adapters.Target, r adapters.Request) (bool, error) {
	name, err := objectName(r)
	if err != nil {
		return false, err
	}
	c, err := a.connect(ctx, t)
	if err != nil {
		return false, err
	}
	defer c.close()
	s, err := c.inventory(ctx, false)
	if err != nil {
		return false, err
	}
	obj := s.objects[name]
	if obj == nil {
		return false, remote.Errorf(remote.Conflict, "TrueNAS no longer holds the imported certificate")
	}
	for i, cert := range r.Bundle.Chain {
		if i >= len(obj.bundle.Chain) || !cert.Equal(obj.bundle.Chain[i]) {
			return false, nil
		}
	}
	return true, nil
}

func (*Adapter) ImportChain(context.Context, adapters.Target, adapters.Request) error {
	return remote.Errorf(remote.Conflict, "the stored TrueNAS certificate is missing the expected chain. TrueNAS imports the chain with the leaf")
}

func (a *Adapter) Bind(ctx context.Context, t adapters.Target, b adapters.Binding, ch adapters.Change) error {
	if err := a.CheckBinding(b); err != nil {
		return err
	}
	c, err := a.connect(ctx, t)
	if err != nil {
		return err
	}
	defer c.close()
	s, err := c.inventory(ctx, true)
	if err != nil {
		return err
	}
	dest := s.objects[ch.To]
	if dest == nil {
		return remote.Errorf(remote.Conflict, "the requested TrueNAS Web UI certificate is missing or changed")
	}
	if dest == s.current {
		return nil
	}
	if s.current.object.Name != ch.From || ch.FromFingerprint != "" && s.current.object.Fingerprint != ch.FromFingerprint {
		return remote.Errorf(remote.Conflict, "the TrueNAS Web UI selection changed after planning")
	}
	var result struct {
		Certificate struct{ ID int } `json:"ui_certificate"`
	}
	if err := c.call(ctx, selectUI, []any{map[string]int{"ui_certificate": dest.id}}, &result); err != nil {
		return err
	}
	if result.Certificate.ID != dest.id {
		return failure(selectUI.rpc, true)
	}
	return nil
}

func (a *Adapter) Rollback(ctx context.Context, t adapters.Target, bs []adapters.Binding, previous map[string]adapters.Change) error {
	if err := a.checkOne(bs); err != nil {
		return err
	}
	ch, ok := previous[WebUI]
	if !ok || len(previous) != 1 || ch.From == "" || ch.To == "" {
		return remote.Errorf(remote.Conflict, "no retained TrueNAS Web UI selection to restore")
	}
	return a.Bind(ctx, t, bs[0], ch)
}

// The selection and UI restart are separate, journalled operations. A lost
// restart reply is reconciled against a fresh TLS connection, never just the
// saved setting. The normal live probe remains responsible for verification.
func (a *Adapter) checkApply(ctx context.Context, c *client, ch adapters.Change) (bool, error) {
	s, err := c.inventory(ctx, true)
	if err != nil {
		return false, err
	}
	if s.current.object.Name != ch.To {
		return false, remote.Errorf(remote.Conflict, "the TrueNAS Web UI selection changed before restart")
	}
	if c.served == "" {
		return false, remote.Errorf(remote.Retryable, "TrueNAS HTTPS did not present a leaf certificate")
	}
	if c.served == s.current.object.Fingerprint {
		return true, nil
	}
	if ch.From != "" {
		if old := s.objects[ch.From]; old == nil || c.served != old.object.Fingerprint {
			return false, remote.Errorf(remote.Conflict, "TrueNAS HTTPS is serving an unexpected certificate")
		}
	}
	return false, nil
}

func (a *Adapter) Applied(ctx context.Context, t adapters.Target, b adapters.Binding, ch adapters.Change) (bool, error) {
	if err := a.CheckBinding(b); err != nil {
		return false, err
	}
	c, err := a.connect(ctx, t)
	if err != nil {
		return false, err
	}
	defer c.close()
	return a.checkApply(ctx, c, ch)
}

func (a *Adapter) Apply(ctx context.Context, t adapters.Target, b adapters.Binding, ch adapters.Change) error {
	if err := a.CheckBinding(b); err != nil {
		return err
	}
	c, err := a.connect(ctx, t)
	if err != nil {
		return err
	}
	defer c.close()
	if done, err := a.checkApply(ctx, c, ch); err != nil || done {
		return err
	}
	var result json.RawMessage
	if err := c.call(ctx, restart, []any{2}, &result); err != nil {
		return err
	}
	if string(result) != "null" {
		return failure(restart.rpc, true)
	}
	return nil
}
