package agent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
	"golang.org/x/sys/unix"
)

// Read only the protected state directory checked by linuxHost.load. Do not
// sweep it, take the service lock, create a cache key or reconcile a change.
func linuxDiagnosticIndex(state string) (objects, receipts []string, partial, quarantined bool, err error) {
	fd, err := unix.Open(state, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, false, false, err
	}
	dir := os.NewFile(uintptr(fd), state)
	defer dir.Close()
	const maxNames = 4096
	names, err := dir.Readdirnames(maxNames + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, false, false, err
	}
	partial = len(names) > maxNames
	names = names[:min(len(names), maxNames)]
	slices.Sort(names)
	for _, name := range names {
		base, quarantine := strings.CutSuffix(name, linuxReceiptQuarantineSuffix)
		base, ok := strings.CutSuffix(base, ".json")
		kind, id, found := strings.Cut(base, "-")
		if !ok || !found || !agentrelease.ValidSHA256(id) {
			continue
		}
		switch {
		case kind == "object" && !quarantine:
			objects = append(objects, id)
		case kind == "files" && !quarantine:
			receipts = append(receipts, id)
		case kind == "files":
			quarantined = true
		}
	}
	const limit = 64
	partial = partial || len(objects) > limit || len(receipts) > limit
	return objects[:min(len(objects), limit)], receipts[:min(len(receipts), limit)], partial, quarantined, nil
}

func linuxDiagnosticLeaf(out *strings.Builder, cert *x509.Certificate, now time.Time) {
	d := linuxCertificateDetails(cert)
	if d.Name != "" {
		fmt.Fprintf(out, "    Common name  %q\n", d.Name)
	}
	if len(d.DNSNames) > 0 {
		fmt.Fprintf(out, "    DNS SANs     %q", strings.Join(d.DNSNames, ", "))
		if d.MoreDNSNames {
			out.WriteString(" (partial list)")
		}
		out.WriteByte('\n')
	}
	if d.Issuer != "" {
		fmt.Fprintf(out, "    Issuer       %q\n", d.Issuer)
	}
	fmt.Fprintf(out, "    Expires      %s", cert.NotAfter.UTC().Format(time.RFC3339))
	if !now.Before(cert.NotAfter) {
		out.WriteString(" (expired)")
	} else if now.Before(cert.NotBefore) {
		out.WriteString(" (not yet valid)")
	}
	fmt.Fprintf(out, "\n    SHA-256      %s\n", linuxFingerprint(cert))
}

// A stopped service may have left an old "connected" status. Report the
// observation in the past tense, without echoing any free text or URLs.
func linuxDiagnosticStatus(out *strings.Builder, state string) {
	var s Status
	if linuxLoadJSON(filepath.Join(state, "status.json"), &s) != nil {
		out.WriteString("No contact status available.\n")
		return
	}
	if !s.LastContact.IsZero() {
		fmt.Fprintf(out, "Last recorded contact  %s\n", s.LastContact.UTC().Format(time.RFC3339))
	}
	switch s.Condition {
	case "pending_enrolment":
		out.WriteString("The agent was waiting for enrollment. Review the request under Agents.\n")
	case "connected":
		if s.Mode == modeInspect {
			out.WriteString("At last contact the host was in Inspect only. Deliveries wait in this mode.\n")
		}
	case "disconnected":
		out.WriteString("The agent last reported a lost connection.\n")
	case "authentication_refused":
		out.WriteString("The server last refused authentication. Check the enrollment under Agents.\n")
	case "server_hold":
		out.WriteString("The server paused this computer. It goes on after an administrator chooses Compare and resume on its page under Agents.\n")
	case "local_hold":
		out.WriteString("The agent reported a hold on file changes. Check the pending change.\n")
	case "database_unconfirmed":
		out.WriteString("The agent is checking a database delivery. Leave the new files in place.\n")
	case "needs_attention":
		out.WriteString("Check the pending database delivery, its directory permissions and the running service settings.\n")
	}
	if s.ClockOffset != 0 {
		fmt.Fprintf(out, "The clock of this computer is %s the server's. Correct the time. The agent then goes on by itself.\n", clock.Off(s.ClockOff()))
	}
}

// Before using any path, tie the entire receipt to its original selector and
// recheck the current local grants. A rollback may restore different owners.
func (d linuxDelivery) recordSelection(tx linuxTransaction) (linuxbinding.Selection, bool) {
	var binding workerchan.Binding
	if len(tx.Binding) > linuxWireLease ||
		tx.To != "" && !agentrelease.ValidSHA256(tx.To) || tx.From != "" && !agentrelease.ValidSHA256(tx.From) ||
		json.Unmarshal([]byte(tx.Binding), &binding) != nil {
		return linuxbinding.Selection{}, false
	}
	raw, err := json.Marshal(binding)
	if err != nil || string(raw) != tx.Binding {
		return linuxbinding.Selection{}, false
	}
	s, unit, err := d.selector(binding)
	// A database can get the certificate that its file already holds.
	if err != nil || tx.To == tx.From && (tx.To == "" || !unit.mysql(s.Unit)) || s.Unit != tx.Unit || len(s.Files) != len(tx.Changes) {
		return linuxbinding.Selection{}, false
	}
	for i, file := range s.Files {
		c := tx.Changes[i]
		if c.Path != file.Path || d.files.scope.allowOwner(file.Path, file.UID, file.GID, unit) != nil ||
			c.After.Digest != "" && d.files.scope.allowOwner(file.Path, c.After.UID, c.After.GID, unit) != nil {
			return linuxbinding.Selection{}, false
		}
	}
	return s, true
}

func linuxDiagnosticLocation(out *strings.Builder, s linuxbinding.Selection) {
	fmt.Fprintf(out, "\n  %q", s.Files[0].Path)
	if s.Unit != "" {
		fmt.Fprintf(out, "  Unit %q", s.Unit)
	} else {
		out.WriteString("  Files only")
	}
	out.WriteByte('\n')
}

func (d linuxDelivery) diagnosticPending(out *strings.Builder) (map[string]bool, bool) {
	tx, err := linuxReadTransaction(d.files.pending())
	defer tx.zero()
	paths := map[string]bool{}
	if errors.Is(err, os.ErrNotExist) {
		return paths, true
	}
	s, ok := d.recordSelection(tx)
	if err != nil || !ok {
		out.WriteString("\nPending change unavailable or outside local scope. Installations are unconfirmed.\n")
		return nil, false
	}
	for _, f := range s.Files {
		paths[f.Path] = true
	}
	out.WriteString("\nPending change")
	linuxDiagnosticLocation(out, s)
	switch tx.Phase {
	case "writing":
		out.WriteString("    File change unfinished. Installation unconfirmed.\n")
	case "activating":
		out.WriteString("    Service activation unconfirmed. Check the service before recovery.\n")
	case linuxDatabasePending:
		if tx.Attempts >= longRetries {
			out.WriteString("    Database reload not confirmed. Automatic retries ended. Check the files, permissions and running settings, then load the files and retry the delivery.\n")
		} else {
			out.WriteString("    Database reload not confirmed. The agent checks again on delivery polls. Check sudo journalctl -u vernimp-agent.service -n 20.\n")
		}
	case linuxDatabaseRejected:
		out.WriteString("    The database rejected the reload. ")
		if tx.Attempts >= longRetries {
			out.WriteString("Automatic retries ended. ")
		}
		out.WriteString("Check the service, socket login and running settings. The agent will check again without another reload.\n")
	case "applied":
		out.WriteString("    Waiting for the agent to finish recording the change.\n")
	}
	if tx.To != "" {
		fmt.Fprintf(out, "    Intended SHA-256  %s\n", tx.To)
	} else {
		out.WriteString("    Restoring the previous files without a certificate.\n")
	}
	return paths, true
}

// A receipt alone is historical evidence. Require a live match of every
// file (including companions, permissions and owners) and the PEM leaf.
func (d linuxDelivery) diagnosticReceipt(out *strings.Builder, key string, pending map[string]bool) string {
	tx, err := linuxReadTransaction(d.files.receiptPath(key))
	defer tx.zero()
	s, ok := d.recordSelection(tx)
	if err != nil || !ok || tx.Phase != "applied" || linuxDigest([]byte(tx.Binding)) != key {
		out.WriteString("\n  Binding unavailable or outside current local scope.\n")
		return ""
	}
	linuxDiagnosticLocation(out, s)
	for _, f := range s.Files {
		if pending[f.Path] {
			out.WriteString("    Pending change. Previous installation unconfirmed.\n")
			return ""
		}
	}
	first := s.Files[0]
	current, err := d.files.snapshot(first.Path)
	defer clear(current.Data)
	switch {
	case err != nil || current.Digest != "" && d.files.scope.allowOwner(first.Path, current.UID, current.GID, d.units[s.Unit]) != nil:
		out.WriteString("    File unavailable. Installation unconfirmed.\n")
	case current.Digest == "":
		out.WriteString("    No certificate file at this location.\n")
	case first.Role == "pkcs12":
		if tx.To != "" && current.matches(tx.Changes[0].After) {
			out.WriteString("    PKCS#12 file matches the receipt. Cannot confirm the certificate without the password.\n")
		} else {
			out.WriteString("    PKCS#12 file changed. Installation unconfirmed.\n")
		}
	default:
		leaf, err := linuxCertificateAt(s.Files, d.files.snapshot, vault.Secret{})
		if errors.Is(err, errLinuxCA) {
			out.WriteString("    The first certificate in the file is a CA. Installation unconfirmed.\n")
		} else if err != nil || leaf == nil {
			out.WriteString("    Cannot read the current certificate. Installation unconfirmed.\n")
		} else {
			// A rollback can faithfully restore a missing companion file.
			// A matching receipt alone does not mean that set is complete.
			complete := true
			for _, change := range tx.Changes {
				if change.After.Digest == "" {
					complete = false
					break
				}
			}
			matched := complete && linuxFingerprint(leaf) == tx.To && current.matches(tx.Changes[0].After) && d.matches(tx) == nil
			if !complete {
				out.WriteString("    Incomplete file set in the receipt. Installation unconfirmed.\n    Current certificate\n")
			} else if matched {
				out.WriteString("    Installed locally. All files match the agent receipt.\n")
			} else {
				out.WriteString("    File set changed or unavailable. Installation unconfirmed.\n    Current certificate\n")
			}
			linuxDiagnosticLeaf(out, leaf, d.clock.Now())
			if matched {
				return tx.To
			}
		}
	}
	if tx.To != "" {
		fmt.Fprintf(out, "    Recorded SHA-256  %s\n", tx.To)
	}
	return ""
}

func (d linuxDelivery) diagnosticCache(ctx context.Context, out *strings.Builder, objects []string, installed map[string]bool) error {
	out.WriteString("\nCertificates fetched by this agent (local cache)\n")
	if len(objects) == 0 {
		out.WriteString("  No cached certificates found. Expired entries can be removed automatically.\n")
		return nil
	}
	key, err := linuxReadPrivate(filepath.Join(d.files.state, "cache.key"), vault.KeySize)
	if err == nil {
		d.vault, err = vault.New(1, key)
	}
	clear(key)
	if err != nil {
		out.WriteString("  Cache unavailable. The protected cache key could not be read.\n")
		return nil
	}
	for _, fp := range objects {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, bundle, err := d.imported(fp)
		switch {
		case err != nil:
			out.WriteString("\n  Cache entry unavailable or no longer valid.\n")
			// An expired entry can still be present before cleanup. Only
			// show a leaf from an authenticated object under its own ID.
			if bundle.Leaf == nil || bundle.Leaf.IsCA || linuxFingerprint(bundle.Leaf) != fp {
				continue
			}
		case installed[fp]:
			out.WriteString("\n  Fetched and installed locally. See matching SHA-256 below.\n")
		default:
			out.WriteString("\n  Staged. No confirmed installation here. This may be an older version.\n")
		}
		linuxDiagnosticLeaf(out, bundle.Leaf, d.clock.Now())
	}
	return nil
}

func linuxDiagnostics(ctx context.Context, c clock.Clock, files linuxFiles, out io.Writer) error {
	objects, receipts, partial, quarantine, err := linuxDiagnosticIndex(files.state)
	if err != nil {
		return errors.New("cannot read the protected agent directory")
	}
	d := linuxDelivery{clock: c, files: files, units: files.units}
	var result, bindings strings.Builder
	result.WriteString("Linux certificate diagnostics · local snapshot only\nOnly a live check by VERNIMP verifies what clients receive.\n")
	linuxDiagnosticStatus(&result, files.state)
	result.WriteString("Check the delivery in VERNIMP for queued work. This command runs offline.\n")
	if partial {
		result.WriteString("Partial report. The local scan limit was reached.\n")
	}
	if quarantine {
		result.WriteString("A quarantined receipt is unavailable. Check the host alert in VERNIMP.\n")
	}
	pending, readable := d.diagnosticPending(&result)
	installed := map[string]bool{}
	bindings.WriteString("\nLocal files and service bindings\n")
	if !readable {
		bindings.WriteString("  Cannot check bindings safely while the pending change is unknown.\n")
	} else if len(receipts) == 0 {
		bindings.WriteString("  No delivery receipts found. Other certificates may exist on this computer.\n")
	} else {
		for _, key := range receipts {
			if err := ctx.Err(); err != nil {
				return err
			}
			if fp := d.diagnosticReceipt(&bindings, key, pending); fp != "" {
				installed[fp] = true
			}
		}
	}

	if err := d.diagnosticCache(ctx, &result, objects, installed); err != nil {
		return err
	}
	result.WriteString(bindings.String())
	text := result.String()
	if len(text) > inventoryLimit {
		const note = "\nPartial report. Output limit reached.\n"
		text = text[:strings.LastIndex(text[:inventoryLimit-len(note)], "\n\n")] + note
	}
	_, err = io.WriteString(out, text)
	return err
}
