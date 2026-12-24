package installer

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/netip"
	"path"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
)

// consoleRecord reads what the running server says about settings that were
// changed in the console. The service account writes the file, so nothing in it
// is trusted: it only says where to look for the console.
func consoleRecord(h Host, dataDir string) (app.ConsoleRecord, bool) {
	var record app.ConsoleRecord
	if dataDir == "" {
		return record, false
	}
	raw, err := h.readTrusted(path.Join(dataDir, app.ConsoleRecordFile), 1<<16, func(st fileState) error {
		if !st.mode.IsRegular() || st.links != 1 {
			return errors.New("not a file of the service")
		}
		return nil
	})
	return record, err == nil && json.Unmarshal(raw, &record) == nil
}

// savedPlace is the address and the names the console used last, if its record
// is usable.
func savedPlace(h Host, a Answers) (Answers, app.ConsoleRecord, bool) {
	record, ok := consoleRecord(h, a.DataDir)
	if !ok {
		return a, record, false
	}
	listen, err := localListener(record.Listen, h.addresses)
	if err != nil || len(record.AllowedHosts) == 0 || len(record.AllowedHosts) > 100 {
		return a, record, false
	}
	if _, _, err := internalca.SplitHosts(record.AllowedHosts); err != nil {
		return a, record, false
	}
	next := a
	next.Listen, next.AllowedHosts = listen, record.AllowedHosts
	// The names of the installer's own record first: they most likely answer.
	slices.SortStableFunc(next.AllowedHosts, func(x, y string) int {
		return cmp.Compare(slices.Index(a.AllowedHosts, y), slices.Index(a.AllowedHosts, x))
	})
	return next, record, true
}

// consoleAnswers are the places where the local console may answer: the
// installer's own record first, then the address that was saved in the console.
func consoleAnswers(h Host, a Answers) []Answers {
	next, _, ok := savedPlace(h, a)
	if !ok || next.Listen == a.Listen && slices.Equal(next.AllowedHosts, a.AllowedHosts) {
		return []Answers{a}
	}
	return []Answers{a, next}
}

// inUse is where the console listens with these answers. An address saved in
// the console lies in the database and survives a removal that keeps the data,
// while the file goes on naming the start address. The server uses the saved
// one only as long as the file names the address it was saved over.
func (c *command) inUse(a Answers) Answers {
	next, record, ok := savedPlace(c.host, a)
	if !ok || record.StartListen != a.Listen {
		return a
	}
	if saved, err := netip.ParseAddrPort(record.Listen); err == nil && saved.Addr().Unmap().IsUnspecified() {
		// Every address of this server, so the one people know stays right.
		if start, err := netip.ParseAddrPort(a.Listen); err == nil {
			next.Listen = netip.AddrPortFrom(start.Addr(), saved.Port()).String()
		}
	}
	return next
}

// localListener accepts an address of this machine only, so the service cannot
// make root connect anywhere else.
func localListener(listen string, addresses func() ([]localAddress, error)) (string, error) {
	address, err := netip.ParseAddrPort(listen)
	if err != nil || address.Port() == 0 || address.Addr().Zone() != "" {
		return "", errors.New("invalid listen address")
	}
	ip := address.Addr().Unmap()
	switch {
	case ip.IsLoopback():
		return netip.AddrPortFrom(ip, address.Port()).String(), nil
	case ip == netip.IPv4Unspecified():
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), address.Port()).String(), nil
	case ip == netip.IPv6Unspecified():
		return netip.AddrPortFrom(netip.IPv6Loopback(), address.Port()).String(), nil
	}
	local, err := addresses()
	if err != nil {
		return "", err
	}
	for _, l := range local {
		if l.ip == ip {
			return netip.AddrPortFrom(ip, address.Port()).String(), nil
		}
	}
	return "", errors.New("the listen address does not belong to this machine")
}

// askConsole asks at each place in turn. The first answer counts; without one
// the error is that of the installer's own record.
func askConsole[T any](h Host, a Answers, ask func(Answers) (T, error)) (T, error) {
	var first error
	for _, place := range consoleAnswers(h, a) {
		answer, err := ask(place)
		if err == nil {
			return answer, nil
		}
		if first == nil {
			first = err
		}
	}
	var none T
	return none, first
}

// consoleValues says which of the settings that reconfigure can change do not
// come from the configuration file. A record of another version is old: that
// one can be from before the console had settings.
func (c *command) consoleValues(dataDir, version string) {
	record, ok := consoleRecord(c.host, dataDir)
	if !ok || record.Version != version {
		return
	}
	var keys []string
	for _, key := range record.Settings {
		if d, known := serversettings.Find(key); known && d.Editable() && !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return
	}
	c.say("Saved in the console: %s. The server uses those values, not the ones in %s. A value you change in the file applies from the next start, and the console then asks which of the two to keep.\n", strings.Join(keys, ", "), configPath)
}
