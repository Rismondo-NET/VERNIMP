package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// The root installer verifies the release and selects the binary. The
// service account cannot select arbitrary files or change the current link.
type tenantUpgrade struct {
	from, to, copy string
	archive        [32]byte
}

func parseTenantUpgrade(args []string, running string) (tenantUpgrade, error) {
	if len(args) != 5 || !updates.ValidVersion(args[1]) || !updates.Newer(args[2], args[1]) ||
		len(args[3]) != 64 || !tenantCopyName.MatchString(args[4]) {
		return tenantUpgrade{}, errTenantChild
	}
	switch args[0] {
	case "tenant-upgrade-stage", "tenant-upgrade-cancel":
		if running != args[1] {
			return tenantUpgrade{}, errTenantChild
		}
	case "tenant-upgrade-commit", "tenant-upgrade-rollback", "tenant-upgrade-confirm", "tenant-upgrade-forward-only":
		if running != args[2] {
			return tenantUpgrade{}, errTenantChild
		}
	default:
		return tenantUpgrade{}, errTenantChild
	}
	u := tenantUpgrade{from: args[1], to: args[2], copy: args[4]}
	if _, err := hex.Decode(u.archive[:], []byte(args[3])); err != nil ||
		u.archive == [32]byte{} || hex.EncodeToString(u.archive[:]) != args[3] {
		return tenantUpgrade{}, errTenantChild
	}
	return u, nil
}

// Keep the old launch intact under a distinct name on the independent
// volume. Neither ordinary start nor crash recovery accepts this state.
// The name identifies the operation. Trust still comes from the external
// history, the verified release, and the authenticated stop records.
func (u tenantUpgrade) claimName() string {
	key := strings.Join([]string{"tenant-upgrade-v1", u.from, u.to, hex.EncodeToString(u.archive[:]), u.copy}, "\x00")
	sum := sha256.Sum256([]byte(key))
	return "upgrade-" + hex.EncodeToString(sum[:]) + ".json"
}

func (u tenantUpgrade) accepts(old app.TenantLaunch) bool {
	return old.Version == u.from && old.First == "" && old.Previous != [32]byte{}
}

func (u tenantUpgrade) reserve(a serviceAuthority, old app.TenantLaunch) bool {
	name := u.claimName()
	return u.accepts(old) && a.current(supervisorReady) && a.matches(supervisorReady, old) &&
		a.root.Rename(supervisorReady, name) == nil && a.sync() &&
		a.current(name) && a.matches(name, old)
}

// Only publish a verified successor. On interruption the same operation
// can finish an exact staged or published successor. Extra or partial
// files are never removed to make a check pass.
func (u tenantUpgrade) publish(a serviceAuthority, old app.TenantLaunch, digest [32]byte, verify func() bool) bool {
	name := u.claimName()
	if !u.accepts(old) || digest == [32]byte{} || digest == old.Previous || verify == nil || !a.matches(name, old) {
		return false
	}
	next := old
	next.Version, next.Previous = u.to, digest
	if a.current(name) && (!verify() || !a.stage(next)) {
		return false
	}
	if a.current(name, supervisorNext) {
		if !a.matches(supervisorNext, next) || !a.matches(name, old) || !verify() ||
			a.root.Rename(supervisorNext, supervisorReady) != nil || !a.sync() {
			return false
		}
	}
	return a.current(name, supervisorReady) && a.matches(supervisorReady, next) &&
		a.matches(name, old) && verify() && a.sync() &&
		a.root.Remove(name) == nil && a.sync() &&
		a.current(supervisorReady) && a.matches(supervisorReady, next)
}
