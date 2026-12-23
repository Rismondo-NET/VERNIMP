package app

import (
	"bytes"
	"context"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// consoleKeys decide where the console answers. They are given up last, in
// this order.
var consoleKeys = []string{"allow_public_listen", "listen", "public_url", "allowed_hosts"}

// choice is what one start uses.
type choice struct {
	cfg     Config
	derived derived
	plan    serversettings.Plan
	// closed are the listeners whose address could not be opened. That can be
	// different later, unlike every other reason.
	closed map[string]string
}

// chooser finds the values a start can use.
type chooser struct {
	file  Config
	start serversettings.Values
	opt   Options
	// unavailable: see unavailableSettings.
	unavailable map[string]string
	// open tries an address. Nil: nothing is opened.
	open func(ctx context.Context, address string) error
	// saved: the console has settings of its own. Without them a listener of
	// the file that cannot be opened stops the start, as it always did.
	saved bool
}

// choose decides which values apply. A value that cannot be used takes
// only itself out, and never the address or the names of the console that were
// confirmed. This also holds for a start value of the file: where it would
// close the console, it is left out and reported.
func (c chooser) choose(ctx context.Context, row store.ServerSettings, now time.Time) (choice, error) {
	c.start = configValues(c.file)
	plan := serversettings.Decide(c.start, row, c.unavailable, now)
	c.saved = len(row.Saved) != 0 || row.Trial != nil
	// The plan is tried whole before it is taken apart.
	if out, err := c.whole(ctx, plan); err == nil {
		return out, nil
	}
	base := plan
	if plan.Trial {
		confirmed := row
		confirmed.Trial = nil
		base = serversettings.Decide(c.start, confirmed, c.unavailable, now)
	}
	out, err := c.usable(ctx, base)
	if err != nil || !plan.Trial {
		return out, err
	}
	// The tried values get their chance on top of what is usable. Another value
	// that does not work here is not their fault.
	if tried, err := c.whole(ctx, out.plan.WithTrial(row.Trial)); err == nil {
		tried.closed = out.closed
		return tried, nil
	}
	out.plan.Ended = serversettings.EndedNoStart
	return out, nil
}

// whole uses the plan as it is, or fails.
func (c chooser) whole(ctx context.Context, plan serversettings.Plan) (choice, error) {
	cfg, d, err := settingsPlan(c.file, c.opt, plan.Values)
	if err != nil {
		return choice{}, err
	}
	if key, err := c.closedListener(ctx, cfg); key != "" {
		return choice{}, err
	}
	return choice{cfg: cfg, derived: d, plan: plan}, nil
}

// usable takes out of the plan what cannot be used, one cause after the other.
func (c chooser) usable(ctx context.Context, base serversettings.Plan) (choice, error) {
	held, off, closed := map[string]string{}, map[string]string{}, map[string]string{}
	for {
		// Every round starts from the plan, because a value that had to give
		// way to another one can be usable without that one.
		plan := base
		for key, reason := range held {
			plan = plan.Hold(key, reason)
		}
		for key, reason := range off {
			if _, saved := plan.Values[key]; !saved {
				plan = plan.TurnOff(key, reason)
			}
		}
		plan = c.yield(plan)
		cfg, d, err := settingsPlan(c.file, c.opt, plan.Values)
		if err != nil {
			drop := c.blame(plan)
			if len(drop) == 0 {
				return choice{}, err // the values of the file alone
			}
			maps.Copy(held, drop)
			continue
		}
		key, err := c.closedListener(ctx, cfg)
		if key == "" {
			return choice{cfg: cfg, derived: d, plan: plan, closed: closed}, nil
		}
		closed[key] = heldReason(err)
		if _, saved := plan.Values[key]; saved {
			held[key] = closed[key]
		} else {
			off[key] = closed[key]
		}
	}
}

// yield lets the confirmed address and names of the console win over another
// value that excludes them. A saved one is held. If the value of the file
// excludes them too, it is left out: that costs one function, not the console.
func (c chooser) yield(plan serversettings.Plan) serversettings.Plan {
	confirmed := func(key string) bool {
		value, saved := plan.Values[key]
		return saved && !bytes.Equal(value, c.start[key])
	}
	giveWay := func(key string, excludes func(Config) (console, reason string)) {
		for range 2 {
			cfg, err := withValues(c.file, plan.Values)
			if err != nil {
				return
			}
			console, reason := excludes(cfg)
			if reason == "" {
				return
			}
			if _, saved := plan.Values[key]; saved {
				plan = plan.Hold(key, reason)
			} else if confirmed(console) {
				plan = plan.TurnOff(key, reason)
			}
		}
	}
	for _, key := range []string{"est_listen", "http_validation_listen", "tls_validation_listen", "worker_listen"} {
		giveWay(key, func(cfg Config) (string, string) {
			address := listenAddresses(cfg)[key]
			switch {
			case address == "":
			case sameSocket(address, cfg.Listen):
				return "listen", "The console already uses " + cfg.Listen + ". Choose another port."
			case key == "est_listen" && !cfg.AllowPublicListen && CheckListenAddress(address, false) != nil && CheckListenAddress(address, true) == nil:
				return "allow_public_listen", address + " is not a private address, and public addresses are not allowed for the console."
			}
			return "", ""
		})
	}
	giveWay("public_url", func(cfg Config) (string, string) {
		if name := unlistedName(cfg); name != "" {
			return "allowed_hosts", "The console answers only to its allowed names. Add " + name + " to them, or choose one of them for the address."
		}
		return "", ""
	})
	return plan
}

// unlistedName is the name in the address of the console if the console does
// not answer to it.
func unlistedName(cfg Config) string {
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Hostname() == "" || slices.ContainsFunc(cfg.AllowedHosts, func(h string) bool { return strings.EqualFold(h, u.Hostname()) }) {
		return ""
	}
	return u.Hostname()
}

// closedListener opens the addresses of this plan once and returns the first
// that does not open. The start address of the console is not among them:
// there is nothing to use instead of it.
func (c chooser) closedListener(ctx context.Context, cfg Config) (string, error) {
	if c.open == nil {
		return "", nil
	}
	for _, key := range []string{"listen", "worker_listen"} {
		address := listenAddresses(cfg)[key]
		if address == "" || address == listenAddresses(c.file)[key] && (key == "listen" || !c.saved) {
			continue
		}
		if err := c.open(ctx, address); err != nil {
			return key, refused(key, "%s", listenProblem(address, err))
		}
	}
	return "", nil
}

// blame finds the fewest saved values without which the rest can be used, and
// why each of them cannot. The values of the console are blamed only when they
// do not work even without all others.
func (c chooser) blame(plan serversettings.Plan) map[string]string {
	fits := func(p serversettings.Plan) error {
		_, _, err := settingsPlan(c.file, c.opt, p.Values)
		return err
	}
	var others, console []string
	for _, key := range slices.Sorted(maps.Keys(plan.Values)) {
		if _, off := plan.Held[key]; !off && !slices.Contains(consoleKeys, key) {
			others = append(others, key)
		}
	}
	for _, key := range consoleKeys {
		if _, saved := plan.Values[key]; saved && plan.Held[key] == "" {
			console = append(console, key)
		}
	}
	blamed := func(drop []string) map[string]string {
		rest := without(plan, drop)
		out := map[string]string{}
		for _, key := range drop {
			with := rest
			with.Values = maps.Clone(rest.Values)
			with.Values[key] = plan.Values[key]
			out[key] = c.whyNot(key, with, fits)
		}
		return out
	}
	for size := 1; size <= 2; size++ {
		if drop := fewest(others, size, func(drop []string) bool { return fits(without(plan, drop)) == nil }); drop != nil {
			return blamed(drop)
		}
	}
	alone := without(plan, others)
	if fits(alone) != nil {
		for size := 1; size <= len(console); size++ {
			if drop := fewest(console, size, func(drop []string) bool { return fits(without(alone, drop)) == nil }); drop != nil {
				return blamed(drop)
			}
		}
		return nil
	}
	// More than two others fail. One can depend on another, so this repeats
	// until nothing more fits.
	left := slices.Clone(others)
	for more := true; more; {
		more = false
		for _, key := range slices.Clone(left) {
			with := alone
			with.Values = maps.Clone(alone.Values)
			with.Values[key] = plan.Values[key]
			if fits(with) == nil {
				alone, more = with, true
				left = slices.DeleteFunc(left, func(k string) bool { return k == key })
			}
		}
	}
	return blamed(left)
}

// whyNot is the reason for one value, in the words of its own check if that
// one refuses it.
func (c chooser) whyNot(key string, with serversettings.Plan, fits func(serversettings.Plan) error) string {
	cfg, err := withValues(c.file, with.Values)
	if err == nil {
		err = checkSetting(key, cfg, c.file)
	}
	if err == nil {
		err = fits(with)
	}
	if err == nil {
		return "It does not fit the other settings of this server."
	}
	return heldReason(err)
}

func without(plan serversettings.Plan, drop []string) serversettings.Plan {
	plan.Values = maps.Clone(plan.Values)
	for _, key := range drop {
		delete(plan.Values, key)
	}
	return plan
}

// fewest returns the first size keys that satisfy enough, or nil.
func fewest(keys []string, size int, enough func([]string) bool) []string {
	if size == 0 {
		if enough(nil) {
			return []string{}
		}
		return nil
	}
	for i := range keys {
		if rest := fewest(keys[i+1:], size-1, func(more []string) bool { return enough(append([]string{keys[i]}, more...)) }); rest != nil {
			return append([]string{keys[i]}, rest...)
		}
	}
	return nil
}
