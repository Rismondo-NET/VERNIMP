package installer

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func (linuxHost) addresses() ([]localAddress, error) {
	links, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	routes, _ := os.ReadFile("/proc/net/route")
	main := defaultRouteLinks(string(routes))
	var list []localAddress
	for _, l := range links {
		if l.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := l.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				list = append(list, localAddress{ip: p.Addr().Unmap(), link: l.Name, main: slices.Contains(main, l.Name)})
			}
		}
	}
	return list, nil
}

func (h linuxHost) hostName(ctx context.Context) string {
	kernel, err := os.Hostname()
	if err != nil {
		return ""
	}
	hosts, _ := os.ReadFile("/etc/hosts")
	if name := fullHostName(kernel, string(hosts)); name != "" || strings.Contains(kernel, ".") {
		return name
	}
	// Only a short name: complete it with a search domain that DNS confirms.
	cfg := dnsConfig()
	if cfg == nil {
		return ""
	}
	for _, domain := range cfg.Search[:min(len(cfg.Search), 3)] {
		name := strings.ToLower(kernel + "." + strings.Trim(domain, "."))
		if usableHostName(name) != "" && len(h.lookupName(ctx, name).dns) > 0 {
			return name
		}
	}
	return ""
}

// dnsConfig names the DNS servers of this host. The local stub of
// systemd-resolved also answers from the hosts file, so its upstream servers
// are asked instead when they are known.
func dnsConfig() *dns.ClientConfig {
	for _, name := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		if cfg, err := dns.ClientConfigFromFile(name); err == nil && len(cfg.Servers) > 0 {
			return cfg
		}
	}
	return nil
}

func (linuxHost) lookupName(ctx context.Context, name string) nameAnswer {
	var answer nameAnswer
	if hosts, err := os.ReadFile("/etc/hosts"); err == nil {
		answer.hosts = hostsEntries(string(hosts))[strings.ToLower(name)]
	}
	cfg := dnsConfig()
	if cfg == nil {
		return answer
	}
	client := &dns.Client{Timeout: 2 * time.Second}
	for _, server := range cfg.Servers[:min(len(cfg.Servers), 3)] {
		for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
			m := new(dns.Msg)
			m.SetQuestion(dns.Fqdn(name), kind)
			reply, _, err := client.ExchangeContext(ctx, m, net.JoinHostPort(server, "53"))
			if err != nil || reply == nil || reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
				break
			}
			answer.asked = true
			for _, rr := range reply.Answer {
				var ip net.IP
				switch r := rr.(type) {
				case *dns.A:
					ip = r.A
				case *dns.AAAA:
					ip = r.AAAA
				}
				if a, ok := netip.AddrFromSlice(ip); ok {
					answer.dns = append(answer.dns, a.Unmap())
				}
			}
		}
		if answer.asked {
			break
		}
	}
	return answer
}

func (h linuxHost) firewall(ctx context.Context, listen netip.AddrPort) (firewallState, error) {
	rule := firewallRule{Address: listen.Addr().String(), Port: listen.Port()}
	if _, err := os.Stat("/usr/sbin/ufw"); err == nil {
		out, err := nativeCommand(ctx, "/usr/sbin/ufw", "status")
		if err != nil {
			return firewallState{}, err
		}
		if active, open := ufwState(out, listen); active {
			rule.Tool = ufw
			return firewallState{rule, open}, nil
		}
	}
	if _, err := os.Stat("/usr/bin/firewall-cmd"); err == nil {
		// The command fails when the daemon does not run.
		if out, err := nativeCommand(ctx, "/usr/bin/firewall-cmd", "--state"); err != nil || out != "running" {
			return firewallState{}, nil
		}
		zone := ""
		own, _ := h.addresses()
		for _, a := range own {
			if a.ip == listen.Addr() && linkPattern.MatchString(a.link) {
				zone, _ = nativeCommand(ctx, "/usr/bin/firewall-cmd", "--get-zone-of-interface="+a.link)
			}
		}
		if !zonePattern.MatchString(zone) {
			var err error
			if zone, err = nativeCommand(ctx, "/usr/bin/firewall-cmd", "--get-default-zone"); err != nil {
				return firewallState{}, err
			}
		}
		rule.Tool, rule.Zone = firewalld, zone
		if !rule.valid() {
			return firewallState{}, errors.New("firewalld named no usable zone")
		}
		// A closed port is reported with exit status 1 and the word no.
		out, _ := nativeCommand(ctx, "/usr/bin/firewall-cmd", rule.commands(true)[1][1], "--query-port="+portText(rule.Port)+"/tcp")
		return firewallState{rule, out == "yes"}, nil
	}
	return firewallState{}, nil
}

func (linuxHost) firewallPort(ctx context.Context, r firewallRule, open bool) error {
	if !r.valid() {
		return errors.New("invalid firewall rule")
	}
	for _, c := range r.commands(open) {
		if _, err := os.Stat(c[0]); !open && errors.Is(err, fs.ErrNotExist) {
			return nil // the firewall is gone, and its rules with it
		}
		if _, err := nativeCommand(ctx, c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}

func (linuxHost) consoleLeaf(ctx context.Context, clk clock.Clock, a Answers, ca []byte, v string) (string, error) {
	result, err := verifiedHealth(ctx, clk, a, ca, v)
	return result.leaf, err
}

func (linuxHost) serviceLog(ctx context.Context) []string {
	out, _ := nativeCommand(ctx, "/usr/bin/journalctl", "--unit="+units[0], "--lines=10", "--output=cat", "--no-pager", "--quiet")
	return recentLog(out)
}

func (linuxHost) setupToken(ctx context.Context, cfg app.Config, clk clock.Clock, version string) (vault.Secret, error) {
	var token vault.Secret
	// The database belongs to the service account; init gives back to it
	// whatever it touches as root.
	err := app.Init(ctx, cfg, app.InitOptions{Stdout: io.Discard, Token: &token, NewToken: true, Log: logging.New(io.Discard, slog.LevelInfo),
		Clock: clk, Version: version, AllowPublicListen: cfg.AllowPublicListen})
	if errors.Is(err, app.ErrAdministratorExists) {
		return vault.Secret{}, err
	}
	if err != nil {
		return vault.Secret{}, initFailure(err)
	}
	if token.IsZero() {
		return token, errors.New("no token was issued; inspect the service and try again")
	}
	return token, nil
}

func (linuxHost) backupManifest(ctx context.Context, name string) (backup.Manifest, error) {
	return backup.ReadManifest(ctx, name)
}

func (linuxHost) restoreData(ctx context.Context, run restoreRun) (restoredData, error) {
	return restoreInto(ctx, run, func(f *os.File) error { return f.Chown(run.service.uid, run.service.gid) })
}

func (linuxHost) runsFrom(dir string) bool {
	exe, err := os.Executable()
	return err == nil && sameFile(exe, path.Join(dir, "vernimp-installer"))
}
