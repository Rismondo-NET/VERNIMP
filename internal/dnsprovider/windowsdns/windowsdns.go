// Package windowsdns sends DNS-01 challenge changes to an enrolled Windows
// worker on a DNS server. The worker applies its own local zone allowlist.
package windowsdns

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const ID = "windows-dns"

var workerID = regexp.MustCompile(`^[a-z0-9_]{1,80}$`)

type credential struct {
	Host               string      `json:"worker_host_id"`
	ReplicationSeconds json.Number `json:"replication_wait_seconds"`
}

type Call func(context.Context, string, workerchan.DNSRecord) error

// ForChannel binds the definition to a server's worker channel.
func ForChannel(c *workerchan.Channel, jobs *engine.Engine) dnsprovider.Definition {
	c.CheckDNSHost = BoundTo
	jobs.Register(workerchan.DNSCleanupKind, c.DNSCleanupHandler(jobs))
	def := Definition(func(ctx context.Context, host string, d workerchan.DNSRecord) error {
		return c.DNSCall(ctx, jobs, host, d)
	})
	def.Fields[0].Description = "DNS server worker"
	def.Fields[0].EmptyHint = "In Hosts, confirm a Windows agent on the DNS server, enable delivery and wait for its first check-in."
	def.Fields[0].Hint = "Use a Windows agent in the same environment as the DNS zone."
	def.Fields[0].Choices = func(ctx context.Context) ([]dnsprovider.Choice, error) {
		hosts, err := c.Hosts(ctx)
		if err != nil {
			return nil, err
		}
		choices := []dnsprovider.Choice{}
		for _, h := range hosts {
			if h.ReadyForDelivery("windows", c.Clock.Now()) {
				choices = append(choices, dnsprovider.Choice{Value: h.ID, Label: h.Hostname + " (" + h.Environment + ", " + h.Address + ")"})
			}
		}
		return choices, nil
	}
	return def
}

func Definition(call Call) dnsprovider.Definition {
	return dnsprovider.Definition{
		ID: ID, SingleZone: true, DisplayName: "Windows DNS Server", Rank: 50, Tested: dnsprovider.SimulatedOnly, JournaledOnly: true,
		Fields: []dnsprovider.Field{
			{Name: "worker_host_id", Description: "ID of the enrolled worker on the DNS server", Required: true},
			{Name: "replication_wait_seconds", Description: "AD replication wait (seconds)", Default: "60", Number: &dnsprovider.NumberRange{Min: 0, Max: 1800}},
		},
		New: func(secret vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
			if call == nil {
				return nil, errors.New("Windows DNS needs the worker channel enabled on this server")
			}
			var c credential
			if json.Unmarshal(secret.Reveal(), &c) != nil || !workerID.MatchString(c.Host) {
				return nil, errors.New("Windows DNS needs the ID of an enrolled worker")
			}
			if len(env.Zones) != 1 || !internalca.ValidDNSName(env.Zones[0]) {
				return nil, errors.New("Windows DNS needs exactly one DNS zone")
			}
			delay := 60
			if c.ReplicationSeconds != "" {
				var err error
				delay, err = strconv.Atoi(c.ReplicationSeconds.String())
				if err != nil || delay < 0 || delay > 1800 || strconv.Itoa(delay) != c.ReplicationSeconds.String() {
					return nil, errors.New("Choose a replication wait between 0 and 1800 seconds")
				}
			}
			return &provider{call: call, host: c.Host, zone: strings.ToLower(env.Zones[0]), delay: time.Duration(delay) * time.Second}, nil
		},
	}
}

// BoundTo tests the current credential again when an agent requests a lease.
func BoundTo(provider string, secret vault.Secret, host string) bool {
	var c credential
	return provider == ID && json.Unmarshal(secret.Reveal(), &c) == nil && c.Host == host
}

type provider struct {
	call       Call
	host, zone string
	delay      time.Duration
}

func (p *provider) RequiredAgent() (string, string) { return p.host, "windows" }
func (p *provider) PropagationDelay() time.Duration { return p.delay }
func (p *provider) Hosts() []string                 { return nil }

func (p *provider) Present(ctx context.Context, fqdn, value string) error {
	return p.change(ctx, fqdn, value, workerchan.DNSPresent)
}

func (p *provider) CleanUp(ctx context.Context, fqdn, value string) error {
	return p.change(ctx, fqdn, value, workerchan.DNSRemove)
}

func (p *provider) change(ctx context.Context, fqdn, value, action string) error {
	name, ok := dnsprovider.ChallengeRelative(fqdn, p.zone)
	if !ok {
		return remote.Errorf(remote.Terminal, "Windows DNS can change only challenge TXT values in the configured zone")
	}
	return p.call(ctx, p.host, workerchan.DNSRecord{Zone: p.zone, Name: name, Value: value, Action: action})
}
