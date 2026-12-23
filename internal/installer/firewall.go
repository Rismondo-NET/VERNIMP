package installer

// The host firewall. The installer opens the console port only after an
// explicit yes, for exactly the address and port the console listens on,
// records the rule in the install state before it does so, and closes only that
// again on removal.

import (
	"context"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	ufw       = "ufw"
	firewalld = "firewalld"
)

var zonePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

type firewallRule struct {
	Tool    string `json:"tool"`
	Zone    string `json:"zone,omitempty"`
	Address string `json:"address"`
	Port    uint16 `json:"port"`
}

// A firewallState is an active firewall and the rule the console needs in it.
// An empty tool means that none of the known ones is active.
type firewallState struct {
	firewallRule
	open bool
}

func portText(port uint16) string { return strconv.Itoa(int(port)) }

func (r firewallRule) valid() bool {
	ip, err := netip.ParseAddr(r.Address)
	if err != nil || ip.Zone() != "" || r.Port < 1024 {
		return false
	}
	return r.Tool == ufw && r.Zone == "" || r.Tool == firewalld && zonePattern.MatchString(r.Zone)
}

// commands are the exact programs and arguments that open or close the port.
func (r firewallRule) commands(open bool) [][]string {
	port := portText(r.Port)
	if r.Tool == ufw {
		rule := []string{"allow", "proto", "tcp", "to", r.Address, "port", port}
		if !open {
			rule = append([]string{"delete"}, rule...)
		}
		return [][]string{append([]string{"/usr/sbin/ufw"}, rule...)}
	}
	verb := "--add-port="
	if !open {
		verb = "--remove-port="
	}
	return [][]string{
		{"/usr/bin/firewall-cmd", "--permanent", "--zone=" + r.Zone, verb + port + "/tcp"},
		{"/usr/bin/firewall-cmd", "--zone=" + r.Zone, verb + port + "/tcp"},
	}
}

// approvedFirewall accepts only commands this file builds, and the questions
// that find out whether a firewall is active.
func approvedFirewall(program string, args []string) bool {
	full := append([]string{program}, args...)
	switch program {
	case "/usr/sbin/ufw":
		if slices.Equal(args, []string{"status"}) {
			return true
		}
		open := len(args) > 0 && args[0] == "allow"
		rest := args
		if !open && len(args) > 0 {
			rest = args[1:]
		}
		if len(rest) != 7 {
			return false
		}
		port, err := strconv.ParseUint(rest[6], 10, 16)
		r := firewallRule{Tool: ufw, Address: rest[4], Port: uint16(port)}
		return err == nil && r.valid() && slices.Equal(full, r.commands(open)[0])
	case "/usr/bin/firewall-cmd":
		if slices.Equal(args, []string{"--state"}) || slices.Equal(args, []string{"--get-default-zone"}) {
			return true
		}
		if len(args) == 1 {
			link, ok := strings.CutPrefix(args[0], "--get-zone-of-interface=")
			return ok && linkPattern.MatchString(link)
		}
		zone, port := "", ""
		for _, a := range args {
			if v, ok := strings.CutPrefix(a, "--zone="); ok {
				zone = v
			}
			for _, verb := range []string{"--add-port=", "--remove-port=", "--query-port="} {
				if v, ok := strings.CutPrefix(a, verb); ok {
					port = strings.TrimSuffix(v, "/tcp")
				}
			}
		}
		n, err := strconv.ParseUint(port, 10, 16)
		r := firewallRule{Tool: firewalld, Zone: zone, Address: "127.0.0.1", Port: uint16(n)}
		if err != nil || !r.valid() {
			return false
		}
		for _, open := range []bool{true, false} {
			for _, want := range r.commands(open) {
				if slices.Equal(full, want) {
					return true
				}
			}
		}
		return slices.Equal(args, []string{"--zone=" + zone, "--query-port=" + port + "/tcp"})
	}
	return false
}

// linkPattern is an interface name as the kernel allows it, without the
// characters that mean something elsewhere.
var linkPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$`)

// ufwState reads `ufw status`: whether it is active, and whether a rule lets
// the port of this address in already.
func ufwState(output string, listen netip.AddrPort) (active, open bool) {
	port := portText(listen.Port())
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if line == "Status: active" {
			active = true
			continue
		}
		to, action, found := strings.Cut(line, " ALLOW")
		// A rule for one sender or one network keeps every other computer out.
		from := strings.TrimSpace(strings.TrimPrefix(action, " IN"))
		if !found || from != "Anywhere" && !strings.HasPrefix(from, "Anywhere ") {
			continue
		}
		f := strings.Fields(to)
		var address, target string
		switch len(f) {
		case 1:
			target = f[0]
		case 2:
			address, target = f[0], f[1]
		}
		if (address == "" || address == listen.Addr().String()) && (target == port || target == port+"/tcp" || target == "Anywhere" && address == "") {
			open = true
		}
	}
	return active, active && open
}

// scope says for whom the rule opens the port. firewalld knows no address here:
// its rule holds for every address in the zone.
func (r firewallRule) scope() string {
	if r.Tool == firewalld {
		return "in zone " + r.Zone
	}
	return "for " + r.Address
}

// shown is the command a person can run instead.
func (r firewallRule) shown(open bool) string {
	parts := make([]string, 0, 2)
	for _, c := range r.commands(open) {
		parts = append(parts, "sudo "+path.Base(c[0])+" "+strings.Join(c[1:], " "))
	}
	return strings.Join(parts, " && ")
}

func (r firewallRule) closedNote() string {
	return fmt.Sprintf("Port %d is closed in %s. To let other computers in: %s", r.Port, r.Tool, r.shown(true))
}

// closeAgreedPort takes back the rule of this installation, and nothing else. A
// rule that could not be removed is named and does not hold up the removal. The
// record keeps it for as long as there is one.
func (c *command) closeAgreedPort(ctx context.Context, s *installState) error {
	if s.Firewall == nil {
		return nil
	}
	r := *s.Firewall
	if err := c.host.firewallPort(ctx, r, false); err != nil {
		c.say("The rule for port %d may still be in %s: it could not be removed. Remove it yourself when %s is running: %s\n", r.Port, r.Tool, r.Tool, r.shown(false))
		return nil
	}
	c.say("Closed port %d in %s %s.\n", r.Port, r.Tool, r.scope())
	s.Firewall = nil
	s.settle(openPort)
	return c.save(s)
}

func firewallQuestion(s firewallState) string {
	return fmt.Sprintf("The firewall %s is active and port %d is closed. Without it other computers cannot open the console.\nOpen port %d %s? [y/N]: ", s.Tool, s.Port, s.Port, s.scope())
}
