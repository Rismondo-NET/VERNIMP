package routeros

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// references is every menu with a setting of the type certificate in the
// RouterOS CLI reference, apart from the listeners in places. RouterOS removes
// a certificate that is in use without complaint, so only this search protects
// it. A router lacks the menus of packages it does not have.
var references = []string{
	"/ip/reverse-proxy",
	"/ip/hotspot/profile",
	"/ip/ipsec/identity",
	"/interface/sstp-client",
	"/interface/ovpn-client",
	"/interface/ovpn-server/server",
	"/interface/dot1x/client",
	"/interface/wireless/security-profiles",
	"/interface/wireless/cap",
	"/interface/wifi",
	"/interface/wifi/configuration",
	"/interface/wifi/network",
	"/interface/wifi/security",
	"/interface/wifi/cap",
	"/interface/wifi/capsman",
	"/cmr/wifi",
	"/caps-man/manager",
	"/caps-man/security",
	"/caps-man/configuration",
	"/caps-man/interface",
	"/caps-man/actual-interface-configuration",
	"/certificate/scep-server",
	"/radius",
	"/user-manager",
	"/tr069-client",
	"/openflow",
	"/tool/netwatch",
	"/system/keymat-provider",
	"/iot/mqtt/brokers",
	"/iot/lora/servers",
	"/iot/wiliot/servers",
}

// singleton reports a menu that is one record, always there if the menu is. It
// has to state its certificate, or "none" or "auto" (measured on RouterOS
// 7.24.8).
func singleton(menu string) bool {
	return slices.Contains([]string{sstpMenu, "/interface/wifi/cap", "/interface/wifi/capsman"}, menu)
}

// longestCheck is the most time from the first read of a menu to the removal. A
// virtual router took 2.4 seconds for all of them.
const longestCheck = 5 * time.Second

func held() error {
	return remote.Errorf(remote.Conflict, "RouterOS: keep the certificate until its identity and the absence of references are confirmed")
}

// possiblyUsed names the setting, never its value: that is somebody else's
// configuration.
func possiblyUsed(menu, field string) error {
	return cause.With(remote.Errorf(remote.Conflict, "possible use of the RouterOS certificate under %s, field %s", menu, field),
		cause.RouterOSCertificateUsed, map[string]any{"place": menu, "field": field})
}

// useUnread keeps the class of err, so that a passing failure is retried. A
// refused sign-in stays as it is: it concerns the whole connection.
func useUnread(menu string, err error) error {
	e, ok := remote.As(err)
	if !ok || e.Kind == remote.Unauthorized {
		return err
	}
	return cause.With(&remote.Error{Kind: e.Kind, RetryAfter: e.RetryAfter, Host: e.Host, Err: err,
		Msg: "RouterOS did not say whether it uses the certificate under " + menu}, cause.RouterOSUseUnread, map[string]any{"place": menu})
}

// use returns the first field of a record that may stand for the certificate:
// any that holds its name, and a certificate setting that holds its ID. The
// name has 24 digits of the fingerprint, so finding it in a list or in a longer
// text is no coincidence. A bare ID counts only in a certificate setting,
// because every menu numbers its own records.
func use(r record, c *certificate) string {
	for _, field := range slices.Sorted(maps.Keys(r)) {
		if strings.Contains(r[field], c.name) || aboutCertificate(field) && slices.ContainsFunc(strings.Split(r[field], ","), func(v string) bool {
			return strings.TrimSpace(v) == c.id
		}) {
			return field
		}
	}
	return ""
}

func aboutCertificate(field string) bool { return strings.Contains(field, "cert") }

// unused reads the complete records of a menu and refuses if one may use the
// certificate. It does not ask for single settings: whether the router objects
// to one it does not know is not established, and silence would read as "not
// used". For the same reason a menu without records has to state a certificate
// setting. There are no rows if the router says that it has no such menu.
func unused(ctx context.Context, t adapters.Target, menu string, c *certificate) ([]record, error) {
	rows, _, err := list(ctx, t, menu, nil)
	if e, ok := remote.As(err); ok && e.Missing {
		return nil, nil
	}
	if err != nil {
		return nil, useUnread(menu, err)
	}
	for _, r := range rows {
		if field := use(r, c); field != "" {
			return nil, possiblyUsed(menu, field)
		}
		if r[".id"] == "" && !slices.ContainsFunc(slices.Collect(maps.Keys(r)), aboutCertificate) {
			return nil, useUnread(menu, unclear())
		}
	}
	if singleton(menu) && (len(rows) != 1 || rows[0]["certificate"] == "") {
		return nil, useUnread(menu, unclear())
	}
	return rows, nil
}

// ownImport finds the certificate by name, fingerprint and private key. nil: the
// router does not hold it under any name.
func ownImport(ctx context.Context, t adapters.Target, name, fp string) (*certificate, error) {
	all, served, err := certificates(ctx, t)
	if err != nil {
		return nil, useUnread(certificateMenu, err)
	}
	if len(all) == 0 {
		return nil, held() // the web server has a certificate, so an empty list is no answer
	}
	for _, c := range all {
		if c.name != name && c.fingerprint == fp {
			return nil, cause.With(held(), cause.RouterOSCertificateRenamed, map[string]any{"name": c.name})
		}
		if c.key && c.fingerprint == "" {
			return nil, useUnread(certificateMenu, unclear()) // it could be the one, renamed
		}
	}
	c := named(all, name)
	if c == nil {
		return nil, nil
	}
	if !c.key {
		return nil, replaced()
	}
	if c.fingerprint != fp || served == fp {
		return nil, held()
	}
	return c, nil
}

func replaced() error {
	return cause.With(held(), cause.RouterOSCertificateReplaced, nil)
}

// removable returns the certificate if nothing on the router uses it, and nil
// if the router no longer has it. It reads the listeners last: a mistake there
// locks people out. since is the moment before the first menu was read.
func removable(ctx context.Context, t adapters.Target, name, fp string) (c *certificate, since time.Time, err error) {
	if fp == "" || fingerprint(fp) != fp || name != leafName(fp) {
		return nil, since, held()
	}
	if c, err = ownImport(ctx, t, name, fp); err != nil || c == nil {
		return nil, since, err
	}
	since = t.Now()
	for _, menu := range references {
		if _, err := unused(ctx, t, menu, c); err != nil {
			return nil, since, err
		}
	}
	again, err := ownImport(ctx, t, name, fp)
	if err != nil || again == nil {
		return nil, since, err
	}
	if again.id != c.id {
		return nil, since, replaced()
	}
	if _, err = unused(ctx, t, sstpMenu, c); err != nil {
		return nil, since, err
	}
	rows, err := unused(ctx, t, serviceMenu, c)
	if err != nil {
		return nil, since, err
	}
	// A listener without a certificate says "none". VERNIMP comes in through
	// www-ssl, so that one has to be there with a certificate.
	web := false
	for _, r := range rows {
		if r.yes("dynamic") || r.yes("connection") || !slices.ContainsFunc(places, func(p place) bool { return p.service && p.name == r["name"] }) {
			continue
		}
		if r["certificate"] == "" {
			return nil, since, useUnread(serviceMenu, unclear())
		}
		web = web || r["name"] == KindWeb && r["certificate"] != none
	}
	if !web {
		return nil, since, useUnread(serviceMenu, unclear())
	}
	return c, since, nil
}

func unclear() error {
	return remote.Errorf(remote.Retryable, "the answer of RouterOS was not what its REST API documents")
}

func (*Adapter) ImportAbsent(ctx context.Context, t adapters.Target, name, fp string) (bool, error) {
	c, _, err := removable(ctx, t, name, fp)
	return err == nil && c == nil, err
}

func (*Adapter) RetireImport(ctx context.Context, t adapters.Target, name, fp string, gate func() error) error {
	c, since, err := removable(ctx, t, name, fp)
	if err != nil || c == nil {
		return err
	}
	if gate == nil {
		return held()
	}
	// Nothing is read between the gate and the removal. The next journaled step
	// confirms that the certificate is gone.
	if err := gate(); err != nil {
		return err
	}
	// RouterOS has no lock. What someone selects in a menu that was already read
	// goes unnoticed, so that time has to be short.
	if t.Now().Sub(since) > longestCheck {
		return cause.With(remote.Errorf(remote.Retryable, "RouterOS answered too slowly to be sure that nothing uses the certificate"), cause.RouterOSTooSlow, nil)
	}
	return write(ctx, t, http.MethodDelete, certificateMenu+"/"+c.id, nil, nil)
}
