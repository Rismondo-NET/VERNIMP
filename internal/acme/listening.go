package acme

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The names of a certificate that are validated through a listener of this
// server (HTTP-01, TLS-ALPN-01). Their answers take the same path as a TXT
// record: planned by dnsplan, journalled before they are published, looked for
// before the CA is asked, and withdrawn when the order ends.

// namePolicy is what the check of a name may reach: public addresses, and the
// private ones of its environment.
func (s *Issuer) namePolicy(environment string) netguard.Policy {
	return netguard.Policy{PrivateWithin: s.Environments.Devices(environment),
		Tenant: s.Environments.TenantNetworks, Purpose: netguard.PurposeDevice, Environment: environment}
}

// reachNames proves, before an order is placed, that a CA would find this
// server under every name it has to answer for. The check needs the names like
// the order itself, so it waits for all of them in the same queue.
func (s *Issuer) reachNames(ctx context.Context, sub subject) error {
	type check struct {
		listener    dnsprovider.Listening
		name, value string
	}
	var checks []check
	listening := listeningAnswers{}
	if err := s.eachListening(ctx, sub, func(ctx context.Context, p store.DNSProfile, name string) error {
		l, value, err := s.testAnswer(ctx, p)
		if err != nil {
			return err
		}
		def, err := s.DNS.Lookup(p.Provider)
		if err != nil {
			return err
		}
		checks = append(checks, check{l, name, value})
		listening.add(def.Challenge, l, name, value)
		return nil
	}); err != nil {
		return err
	}
	defer func() {
		for _, c := range checks {
			_ = c.listener.CleanUp(ctx, c.name, c.value)
		}
	}()
	if err := listening.hold(ctx, sub.cert.ID); err != nil {
		return err
	}
	for _, c := range checks {
		if err := c.listener.Present(ctx, c.name, c.value); err != nil {
			return err
		}
		if err := c.listener.Reach(ctx, c.name, c.value); err != nil {
			return err
		}
	}
	return nil
}

// eachListening runs look for every name that is validated through a listener.
func (s *Issuer) eachListening(ctx context.Context, sub subject, look func(context.Context, store.DNSProfile, string) error) error {
	listens := false
	for _, p := range sub.profiles {
		if def, err := s.DNS.Lookup(p.Provider); err == nil && def.Challenge != "" {
			listens = true
		}
	}
	if !listens {
		return nil
	}
	plan, err := s.plan(ctx, sub)
	if err != nil {
		return err
	}
	for _, a := range plan {
		if a.Method == "" {
			continue
		}
		if err := look(ctx, sub.profiles[a.Profile.ID], a.Domain); err != nil {
			return err
		}
	}
	return nil
}

// ReachNames checks every name of a certificate that a CA validates through a
// listener of this server. A certificate without such a name passes. A name that
// cannot be judged now does not hide another one that leads elsewhere.
func (s *Issuer) ReachNames(ctx context.Context, certificateID string) error {
	sub, err := s.load(ctx, certificateID, "")
	if err != nil {
		return err
	}
	var unclear error
	err = s.eachListening(ctx, sub, func(ctx context.Context, p store.DNSProfile, name string) error {
		err := s.ReachName(ctx, p, name)
		if err != nil && cause.Of(err).Code != cause.NameUnreachable {
			unclear = err
			return nil
		}
		return err
	})
	if err == nil {
		err = unclear
	}
	return err
}

// ReadyNames says whether this server refuses to answer for a name of the
// certificate, because the listener is off for example. It asks nobody.
func (s *Issuer) ReadyNames(ctx context.Context, certificateID string) error {
	sub, err := s.load(ctx, certificateID, "")
	if err != nil {
		return err
	}
	return s.readyNames(ctx, sub)
}

// readyNames asks for every name, so that all of them wait for one decision
// and not one after the other. A refusal comes before a wait.
func (s *Issuer) readyNames(ctx context.Context, sub subject) error {
	var waits error
	err := s.eachListening(ctx, sub, func(ctx context.Context, p store.DNSProfile, name string) error {
		prov, err := s.provider(ctx, p)
		if err != nil {
			return err
		}
		l, ok := prov.(dnsprovider.Listening)
		if !ok {
			return nil
		}
		var wait *engine.Wait
		if err = l.Ready(ctx, name); errors.As(err, &wait) {
			waits = err
			return nil
		}
		return err
	})
	if err == nil {
		err = waits
	}
	return err
}

// listeningAnswers are the answers of one order on the listeners, by challenge
// type. An order holds all of its names or waits without any.
type listeningAnswers map[string]*struct {
	provider dnsprovider.Listening
	answers  map[string]string
}

func (a listeningAnswers) add(method string, prov dnsprovider.Provider, name, value string) {
	l, ok := prov.(dnsprovider.Listening)
	if !ok {
		return
	}
	if a[method] == nil {
		a[method] = &struct {
			provider dnsprovider.Listening
			answers  map[string]string
		}{l, map[string]string{}}
	}
	a[method].answers[name] = value
}

// hold takes the names for a certificate. It has one order at a time, and its
// next one may keep the place of the last in the queue.
func (a listeningAnswers) hold(ctx context.Context, certificateID string) error {
	for _, m := range a {
		if err := m.provider.Hold(ctx, certificateID, m.answers); err != nil {
			return err
		}
	}
	return nil
}

// ReachName publishes a random answer for one name, asks for it through the
// public name and withdraws it. The CA is not involved.
func (s *Issuer) ReachName(ctx context.Context, p store.DNSProfile, name string) error {
	l, value, err := s.testAnswer(ctx, p)
	if err != nil {
		return err
	}
	if err := l.Present(ctx, name, value); err != nil {
		return err
	}
	defer func() { _ = l.CleanUp(ctx, name, value) }()
	return l.Reach(ctx, name, value)
}

// testAnswer makes a random answer for the listener of a profile.
func (s *Issuer) testAnswer(ctx context.Context, p store.DNSProfile) (dnsprovider.Listening, string, error) {
	prov, err := s.provider(ctx, p)
	if err != nil {
		return nil, "", err
	}
	l, ok := prov.(dnsprovider.Listening)
	if !ok {
		return nil, "", remote.Errorf(remote.Terminal, "profile %s does not answer on this server", p.Name)
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, "", err
	}
	return l, base64.RawURLEncoding.EncodeToString(raw[:]) + ".check", nil
}

// answered makes sure that an answer is published, which a restart undoes, and
// that it is found under the public name.
func (s *Issuer) answered(ctx context.Context, l dnsprovider.Listening, name, value string, late bool) error {
	if err := l.Present(ctx, name, value); err != nil {
		return err
	}
	err := l.Reach(ctx, name, value)
	if e, ok := remote.As(err); ok && !late {
		return &engine.Wait{After: s.spread(), Reason: e.Error()}
	}
	return err
}

// answeredBy maps the names that the journal of an order answers through a
// listener to their challenge type.
func (s *Issuer) answeredBy(ctx context.Context, orderID string) (map[string]string, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT r.name,p.provider FROM dns_records r JOIN dns_profiles p ON p.id=r.dns_profile_id WHERE r.order_id=?`, orderID)
	if err != nil {
		return nil, remote.New(remote.Retryable, "load validation answers", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, provider string
		if err := rows.Scan(&name, &provider); err != nil {
			return nil, err
		}
		if def, err := s.DNS.Lookup(provider); err == nil && def.Challenge != "" {
			out[strings.TrimSuffix(name, ".")] = def.Challenge
		}
	}
	return out, rows.Err()
}

// withdrawAnswers removes the answers an ended order left on the listeners and
// returns the remaining profiles, which hold DNS records.
func (s *Issuer) withdrawAnswers(ctx context.Context, orderID string, profiles []string) ([]string, error) {
	var rest []string
	for _, id := range profiles {
		p, err := store.GetDNSProfile(ctx, s.DB.SQL(), id)
		if err != nil {
			return nil, err
		}
		if def, err := s.DNS.Lookup(p.Provider); err != nil || def.Challenge == "" {
			rest = append(rest, id)
			continue
		}
		var wait *engine.Wait
		if err := s.removeRecords(ctx, orderID, id); err != nil && !errors.As(err, &wait) {
			// The next sweep tries again. The other orders do not wait for it.
			s.Log.Warn("a validation answer was not withdrawn", "order", orderID, "error", err.Error())
		}
	}
	return rest, nil
}
