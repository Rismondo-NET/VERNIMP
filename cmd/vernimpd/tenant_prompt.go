package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// All replies, including the two separate password entries, are read from
// the controlling terminal. Never fall back to flags, stdin or environment.
type tenantPrompt func(context.Context, string, bool) ([]byte, error)

var (
	errSetupPreflight = errors.New("tenant preparation stopped before sign-in. Check the terminal, profile, configuration, mount and writable temporary storage")
	errSetupLogin     = errors.New("tenant preparation stopped during sign-in or backup. Inspect the stopped source, audit log and cold copy before any further action")
	errSetupReview    = errors.New("tenant preparation stopped before approval. The sign-in and cold copy remain. Keep the installation offline")
	errSetupUnknown   = errors.New("tenant conversion outcome unknown. Keep the service stopped and inspect the original and independent records. Do not retry")
)

// The isolated backup rehearsal needs a private writable directory. Probe
// the same operation before login and again before spending the approval.
// This does not reserve space or guarantee that a later write will succeed.
func tenantScratchReady(base string) bool {
	if !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return false
	}
	dir, err := os.MkdirTemp(base, "vernimp-check-")
	if err != nil {
		return false
	}
	probe := filepath.Join(dir, "probe")
	f, e := os.OpenFile(probe, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		_ = os.Remove(dir)
		return false
	}
	n, werr := f.Write([]byte{0})
	syncErr := f.Sync()
	closeErr := f.Close()
	removeErr := os.Remove(probe)
	dirErr := os.Remove(dir)
	return n == 1 && werr == nil && syncErr == nil && closeErr == nil && removeErr == nil && dirErr == nil
}

type tenantSetup struct {
	config, root, cold string
	installed          bool
}

// Catch an occupied or incomplete layout before creating a session. The
// application rechecks identities under its own locks before admission.
func (s tenantSetup) vacant() bool {
	for dir, names := range map[string][]string{
		"attempt": {"backup"}, "attempt/backup": nil, "state": {"reserved", "restart"},
		"state/reserved": nil, "state/restart": nil, "first": nil, "records": nil, "history": nil,
	} {
		path := filepath.Join(s.root, dir)
		switch dir {
		case "attempt":
			path = s.attempt()
		case "attempt/backup":
			path = filepath.Join(s.attempt(), "backup")
		}
		st, err := os.Lstat(path)
		if err != nil || !st.IsDir() || runtime.GOOS != "windows" && st.Mode().Perm() != 0700 {
			return false
		}
		entries, err := os.ReadDir(path)
		if err != nil || len(entries) != len(names) {
			return false
		}
		for _, entry := range entries {
			if !entry.IsDir() || !slices.Contains(names, entry.Name()) {
				return false
			}
		}
	}
	return true
}

// Both profile names are accepted and mean the same: every installation goes
// through one check of its present state.
func parseTenantSetup(args []string) (tenantSetup, error) {
	installed := len(args) == 9 && args[8] == "-installed"
	if installed {
		args = args[:8]
		if args[1] != tenantConfigPath || args[3] != tenantMount ||
			filepath.Dir(args[5]) != tenantCopyMount || !tenantCopyName.MatchString(filepath.Base(args[5])) {
			return tenantSetup{}, errTenantChild
		}
	}
	if len(args) != 8 || args[0] != "-config" || args[2] != "-root" || args[4] != "-cold" || args[6] != "-profile" ||
		args[7] != "first" && args[7] != "existing" {
		return tenantSetup{}, errTenantChild
	}
	for _, p := range []string{args[1], args[3], args[5]} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || filepath.Dir(p) == p || !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl) {
			return tenantSetup{}, errTenantChild
		}
	}
	inside := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		return err == nil && filepath.IsLocal(rel)
	}
	if inside(args[3], args[5]) || inside(args[5], args[3]) || inside(args[3], args[1]) || inside(args[5], args[1]) {
		return tenantSetup{}, errTenantChild
	}
	return tenantSetup{args[1], args[3], args[5], installed}, nil
}

func (s tenantSetup) attempt() string {
	if s.root == tenantMount {
		return app.TenantAttemptDir
	}
	return filepath.Join(s.root, "attempt")
}

func (s tenantSetup) launch(installation string) app.TenantLaunch {
	return app.TenantLaunch{Version: version, Installation: installation,
		Attempt: s.attempt(), State: filepath.Join(s.root, "state"),
		Records: filepath.Join(s.root, "records"), External: filepath.Join(s.root, "history"), First: filepath.Join(s.root, "first")}
}

func (ask tenantPrompt) password(ctx context.Context, prompt string) (vault.Secret, error) {
	b, err := ask(ctx, prompt, true)
	defer clear(b)
	if err != nil || len(b) == 0 || len(b) > 1024 || ctx.Err() != nil {
		return vault.Secret{}, errTenantChild
	}
	return vault.NewSecret(b), nil
}

// An actual denial becomes durable history. Catch typing mistakes before
// calling the authentication service, including during reauthentication.
func (ask tenantPrompt) checkedPassword(ctx context.Context, prompt string) (vault.Secret, error) {
	first, err := ask.password(ctx, prompt)
	if err != nil {
		return vault.Secret{}, err
	}
	repeat, err := ask.password(ctx, "Repeat this entry to check for typing errors: ")
	defer repeat.Zero()
	if err != nil || subtle.ConstantTimeCompare(first.Reveal(), repeat.Reveal()) != 1 || ctx.Err() != nil {
		first.Zero()
		return vault.Secret{}, errTenantChild
	}
	return first, nil
}

func (ask tenantPrompt) confirm(ctx context.Context, launch app.TenantLaunch, c app.LocalConversion, plan splitrecovery.Plan) (vault.Secret, error) {
	if ctx.Err() != nil || plan.InstallationID != launch.Installation || plan.ServerVersion != launch.Version ||
		plan.AdminID != c.Admin || plan.TenantName != c.Name || plan.DeadlineMS != c.Deadline.UnixMilli() {
		return vault.Secret{}, errTenantChild
	}
	canonical, err := plan.Canonical()
	digest, e := plan.Digest()
	if err != nil || e != nil {
		return vault.Secret{}, errTenantChild
	}
	// Require a fresh, plan-specific typed response. No default, prefix,
	// implicit yes or unattended mode. The service stays offline on success.
	challenge := "CONVERT " + digest[:12]
	prompt := "Review the offline conversion plan. The original database will become the first tenant.\n" +
		string(canonical) + "\nSHA-256 " + digest + "\nType " + challenge + " to continue or press Enter to cancel.\n> "
	answer, err := ask(ctx, prompt, false)
	defer clear(answer)
	if err != nil || !bytes.Equal(answer, []byte(challenge)) || ctx.Err() != nil {
		return vault.Secret{}, errTenantChild
	}
	return ask.checkedPassword(ctx, "Confirm with the administrator password: ")
}
