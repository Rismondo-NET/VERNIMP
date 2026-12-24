package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/keyuse"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ConditionConsoleNames is the alert of names the console answers to but has no
// certificate for.
const ConditionConsoleNames = "console_names"

// managedCertificate is a certificate VERNIMP issued, selected for the console,
// with its key opened into memory. The key is never written anywhere.
type managedCertificate struct {
	name        string // the console name it was selected for
	versionID   string
	fingerprint string
	cert        *tls.Certificate
}

// managedSet is what the console serves besides the fallback certificate.
type managedSet struct {
	certs []managedCertificate
	// unavailable are the selected versions that could not be opened, by name.
	unavailable map[string]string
}

// consoleHost is the console as the adapter for it sees it. The server owns the
// listener and the names. The cell owns the certificates, their keys and the
// selection: the installation itself, or its default tenant, which is the only
// one that may choose what the console presents.
//
// shared is set in an installation with tenants, see sharedConsole.
type consoleHost struct {
	a, cell *App
	shared  *sharedConsole
}

// consoleCell is the owner of the console's selections. A default tenant that
// did not start has none to offer, and the internal CA's certificate serves.
func (a *App) consoleCell() *App {
	if a.cells() == nil {
		return a
	}
	for _, child := range a.cells() {
		if child.Default {
			return child
		}
	}
	return nil
}

// ConsoleListener reports the configured address and whether the active TCP
// listener is bound there. Never infer a destination from DNS or a request.
func (h consoleHost) ConsoleListener() (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(h.a.Config.Listen)
	bound := h.a.consoleListener.Load()
	return ap, err == nil && bound != nil && bound.AddrPort() == ap
}

// Serves implements the adapter's Host interface.
func (h consoleHost) Serves(name string) bool {
	return slices.ContainsFunc(h.a.Config.AllowedHosts, func(allowed string) bool { return strings.EqualFold(allowed, name) })
}

// Held implements the adapter's Host interface.
func (h consoleHost) Held(ctx context.Context, fingerprint string) (bool, error) {
	_, err := h.cell.openVersion(ctx, fingerprint)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, store.ErrNotFound), errors.Is(err, errKeyMismatch):
		return false, nil
	}
	return false, err
}

// Selected implements the adapter's Host interface: the leaf fingerprint presented for
// name (empty while it is the internal CA's certificate) and its end.
func (h consoleHost) Selected(ctx context.Context, name string) (string, time.Time, error) {
	row, err := store.GetConsoleSelection(ctx, h.cell.DB.SQL(), name)
	if errors.Is(err, store.ErrNotFound) {
		var end time.Time
		if c := h.a.fallbackCertificate(); c != nil && c.Leaf != nil {
			end = c.Leaf.NotAfter
		}
		return "", end, nil
	}
	if err != nil {
		return "", time.Time{}, err
	}
	v, err := store.GetVersion(ctx, h.cell.DB.SQL(), row.VersionID)
	if err != nil {
		return "", time.Time{}, err
	}
	return row.Fingerprint, v.NotAfter, nil
}

// Select implements the adapter's Host interface.
func (h consoleHost) Select(ctx context.Context, name, fingerprint string) error {
	a := h.cell
	var version store.Version
	if fingerprint != "" {
		v, err := a.openVersion(ctx, fingerprint)
		if err != nil {
			return err
		}
		version = v.version
	}
	if h.shared != nil {
		if err := h.shared.admitSelection(ctx, name, version); err != nil {
			return err
		}
	}
	detail := map[string]any{"fingerprint": fingerprint, "internalCA": fingerprint == ""}
	if h.shared != nil {
		detail["correlationId"], detail["requestedBy"] = store.NewID("pair"), engine.Requester(ctx)
	}
	err := a.DB.Tx(ctx, func(tx *sql.Tx) error {
		before := ""
		if cur, err := store.GetConsoleSelection(ctx, tx, name); err == nil {
			before = cur.Fingerprint
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		var err error
		if fingerprint == "" {
			err = store.DeleteConsoleSelection(ctx, tx, name)
		} else {
			err = store.SetConsoleSelection(ctx, tx, store.ConsoleSelection{Name: name, Fingerprint: fingerprint, VersionID: version.ID, Selected: a.Service.Clock.Now()})
		}
		if err != nil {
			return err
		}
		detail["previous"] = before
		return a.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: consoleSelected, ObjectType: "console_name", ObjectID: name, Detail: detail})
	})
	if err != nil {
		return err
	}
	if h.shared != nil {
		h.shared.unrecorded.Store(true)
		h.shared.recordSelections(ctx)
	}
	if err := h.a.reloadManaged(ctx, a); err != nil {
		return fmt.Errorf("the selection was recorded but could not be loaded: %w", err)
	}
	h.a.checkConsoleNames(ctx)
	return nil
}

// errKeyMismatch: the version's key cannot be opened, or does not belong to its
// certificate. The version is then not one the console can serve.
var errKeyMismatch = errors.New("the key of this version cannot be opened or does not belong to its certificate")

type openedVersion struct {
	version store.Version
	cert    *tls.Certificate
}

// openVersion finds the version with the leaf fingerprint and opens its key
// from the vault into memory. The key does not leave this process.
func (a *App) openVersion(ctx context.Context, fingerprint string) (openedVersion, error) {
	v, err := store.VersionByFingerprint(ctx, a.DB.SQL(), fingerprint)
	if err != nil {
		return openedVersion{}, err
	}
	key, err := a.Keys.Get(keyuse.Here(ctx), a.DB.SQL(), v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
	if err != nil {
		return openedVersion{}, errKeyMismatch
	}
	cert, err := tls.X509KeyPair([]byte(v.LeafPEM+v.ChainPEM), key.Reveal())
	if err != nil {
		return openedVersion{}, errKeyMismatch
	}
	if cert.Leaf == nil {
		if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return openedVersion{}, errKeyMismatch
		}
	}
	if pki.Fingerprint(cert.Leaf) != fingerprint {
		return openedVersion{}, errKeyMismatch
	}
	return openedVersion{version: v, cert: &cert}, nil
}

// reloadManaged reads the selections of the cell that owns them and opens the
// keys of the versions they name. A selection whose version or key cannot be opened is skipped and
// reported; the others are used.
func (a *App) reloadManaged(ctx context.Context, cell *App) error {
	if cell == nil {
		return errors.New("the default tenant is not running")
	}
	a.managedMu.Lock()
	defer a.managedMu.Unlock()
	rows, err := store.ListConsoleSelections(ctx, cell.DB.SQL())
	if err != nil {
		return err
	}
	set := &managedSet{unavailable: map[string]string{}}
	for _, row := range rows {
		o, err := cell.openVersion(ctx, row.Fingerprint)
		if err != nil {
			set.unavailable[row.Name] = "the selected certificate version or its key cannot be opened"
			a.Log.Error("a certificate selected for the console cannot be opened", "name", row.Name)
			continue
		}
		set.certs = append(set.certs, managedCertificate{name: row.Name, versionID: o.version.ID, fingerprint: row.Fingerprint, cert: o.cert})
	}
	a.managed.Store(set)
	return nil
}

// managedFor returns the managed certificate to present for an SNI name: one
// selected for the console, inside its validity on the injected clock, whose
// names cover the name (a wildcard covers one label). A certificate selected for
// exactly that name wins; otherwise the one that is valid longest.
func (a *App) managedFor(sni string) *tls.Certificate {
	sni = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sni), "."))
	set := a.managed.Load()
	if sni == "" || set == nil {
		return nil
	}
	now := a.Service.Clock.Now()
	var best *managedCertificate
	for i := range set.certs {
		c := &set.certs[i]
		leaf := c.cert.Leaf
		if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.VerifyHostname(sni) != nil {
			continue
		}
		switch {
		case best == nil:
			best = c
		case c.name == sni && best.name != sni:
			best = c
		case (c.name == sni) == (best.name == sni) && c.cert.Leaf.NotAfter.After(best.cert.Leaf.NotAfter):
			best = c
		}
	}
	if best == nil {
		return nil
	}
	return best.cert
}

// nextManagedEnd is the earliest end of validity, still ahead, among the
// certificates selected for the console.
func (a *App) nextManagedEnd() (time.Time, bool) {
	set := a.managed.Load()
	if set == nil {
		return time.Time{}, false
	}
	now := a.Service.Clock.Now()
	var end time.Time
	for _, c := range set.certs {
		if na := c.cert.Leaf.NotAfter; na.After(now) && (end.IsZero() || na.Before(end)) {
			end = na
		}
	}
	return end, !end.IsZero()
}

// fallbackCertificate is what the console presents when no managed certificate
// answers for the name: the certificate of tls_cert, or the internal CA's.
func (a *App) fallbackCertificate() *tls.Certificate {
	if c := a.configured.Load(); c != nil {
		return c
	}
	return a.console.Load()
}

// consoleCertificateFor is the console listener's GetCertificate: by SNI, a
// managed certificate that covers the name, otherwise the fallback (which
// serves the console's IP address and every name that is not covered).
func (a *App) consoleCertificateFor(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := a.managedFor(hello.ServerName); c != nil {
		return c, nil
	}
	if c := a.fallbackCertificate(); c != nil {
		return c, nil
	}
	return nil, errors.New("the console has no certificate to present")
}

// CAPermits says whether a CA certificate's name constraints allow it to sign
// for a host name or address, as a verifier would read them. Without
// constraints of a kind, nothing of that kind is excluded.
func CAPermits(ca *x509.Certificate, host string) bool {
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if ip := net.ParseIP(host); ip != nil {
		if len(ca.PermittedIPRanges) == 0 {
			return true
		}
		return slices.ContainsFunc(ca.PermittedIPRanges, func(n *net.IPNet) bool { return n.Contains(ip) })
	}
	if len(ca.PermittedDNSDomains) == 0 {
		return true
	}
	return slices.ContainsFunc(ca.PermittedDNSDomains, func(d string) bool {
		d = strings.ToLower(d)
		if d == "" {
			return true
		}
		if strings.HasPrefix(d, ".") {
			return strings.HasSuffix(host, d)
		}
		return host == d || strings.HasSuffix(host, "."+d)
	})
}

// splitSignable divides allowed host names into the ones the internal CA may
// sign and the rest.
func (a *App) splitSignable(hosts []string) (signable, unsigned []string) {
	for _, h := range hosts {
		if a.CA != nil && CAPermits(a.CA.Certificate(), h) {
			signable = append(signable, h)
		} else {
			unsigned = append(unsigned, h)
		}
	}
	return signable, unsigned
}

// ConsoleNames says, for every name of allowed_hosts, which certificate the
// console presents for it now.
func (a *App) ConsoleNames(ctx context.Context) []httpapi.ConsoleName {
	now := a.Service.Clock.Now()
	valid := func(c *x509.Certificate) bool { return c != nil && !now.Before(c.NotBefore) && now.Before(c.NotAfter) }
	set := a.managed.Load()
	fallback := a.fallbackCertificate()
	fallbackKind := httpapi.NameInternalCA
	if a.configured.Load() != nil {
		fallbackKind = httpapi.NameConfigured
	}
	out := make([]httpapi.ConsoleName, 0, len(a.Config.AllowedHosts))
	for _, name := range a.Config.AllowedHosts {
		n := httpapi.ConsoleName{Name: name}
		lower := strings.ToLower(strings.Trim(name, "[]"))
		isIP := net.ParseIP(lower) != nil
		// A managed certificate answers by the name in the handshake; a client that
		// connects to an address sends none.
		if !isIP {
			if c := a.managedFor(lower); c != nil {
				n.Certificate, n.Fingerprint = httpapi.NameManaged, pki.Fingerprint(c.Leaf)
				na := c.Leaf.NotAfter.UTC().Format(time.RFC3339)
				n.NotAfter = &na
				out = append(out, n)
				continue
			}
		}
		switch {
		case fallback != nil && fallback.Leaf != nil && valid(fallback.Leaf) && fallback.Leaf.VerifyHostname(lower) == nil:
			n.Certificate, n.Fingerprint = fallbackKind, pki.Fingerprint(fallback.Leaf)
			na := fallback.Leaf.NotAfter.UTC().Format(time.RFC3339)
			n.NotAfter = &na
		default:
			n.Certificate = httpapi.NameNone
			switch {
			case fallbackKind == httpapi.NameInternalCA && (a.CA == nil || !CAPermits(a.CA.Certificate(), lower)):
				n.Reason = "the internal CA of this installation may not sign this name"
			case fallback == nil || fallback.Leaf == nil:
				n.Reason = "the console has no certificate yet"
			case !valid(fallback.Leaf):
				n.Reason = "the console's own certificate is not valid now"
			default:
				n.Reason = "the console's own certificate does not name it"
			}
		}
		if !isIP && set != nil {
			for _, c := range set.certs {
				if c.cert.Leaf.VerifyHostname(lower) == nil && !valid(c.cert.Leaf) {
					n.Reason = strings.TrimSpace(n.Reason + "; the managed certificate for it ended on " + c.cert.Leaf.NotAfter.UTC().Format("2006-01-02"))
					n.Reason = strings.TrimPrefix(n.Reason, "; ")
				}
			}
			if why, bad := set.unavailable[lower]; bad {
				n.Reason = strings.TrimPrefix(strings.TrimSpace(n.Reason+"; "+why), "; ")
			}
		}
		out = append(out, n)
	}
	return out
}

// checkConsoleNames opens the alert that names the allowed names the console has
// no certificate for, with the next step, and closes it when there are none.
func (a *App) checkConsoleNames(ctx context.Context) {
	var missing []string
	for _, n := range a.ConsoleNames(ctx) {
		if n.Certificate == httpapi.NameNone {
			entry := n.Name
			if n.Reason != "" {
				entry += " (" + n.Reason + ")"
			}
			missing = append(missing, entry)
		}
	}
	if len(missing) == 0 {
		if err := a.Audit.CloseAlert(ctx, a.DB.SQL(), "system", "console", ConditionConsoleNames); err != nil {
			a.Log.Error("closing the console names alert failed", "error", err.Error())
		}
		return
	}
	msg := "The console has no certificate for these names: " + strings.Join(missing, "; ") + ". A client that checks certificates refuses the connection under them."
	if err := a.Audit.RaiseAlert(ctx, a.DB.SQL(), "system", "console", ConditionConsoleNames, msg); err != nil {
		a.Log.Error("opening the console names alert failed", "error", err.Error())
	}
}

// uncoveredNames lists the names no certificate answers for.
func uncoveredNames(names []httpapi.ConsoleName) []string {
	var out []string
	for _, n := range names {
		if n.Certificate == httpapi.NameNone {
			out = append(out, n.Name)
		}
	}
	return out
}
