package agent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/mysqlwire"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
	"golang.org/x/sys/unix"
)

const (
	linuxServicesBudget   = 25 * time.Second
	linuxInventoryLeaves  = 64
	linuxInspectionLeaves = 128 // with the leaves that service files name
)

// linuxOpenService opens a file or a directory of a service for reading. The
// directories can belong to the service, so their owner can replace any part of
// the path at any time. The open follows no link, does not wait for the other
// end of a FIFO and refuses the files that the kernel makes.
func linuxOpenService(root string) func(string, bool) (*os.File, error) {
	return func(name string, dir bool) (*os.File, error) {
		failed := func(err error) (*os.File, error) { return nil, &os.PathError{Op: "open", Path: name, Err: err} }
		if !path.IsAbs(name) || path.Clean(name) != name {
			return failed(unix.EINVAL)
		}
		parent, err := linuxOpenParent(root, name, func(int) bool { return true })
		if err != nil {
			return failed(err)
		}
		defer parent.close()
		flags, last := unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, parent.name
		if dir {
			flags |= unix.O_DIRECTORY
		}
		if last == "" {
			last = "." // the root itself
		}
		fd, err := unix.Openat(parent.parent, last, flags, 0)
		if err != nil {
			return failed(err)
		}
		// A second mount of /proc can be anywhere, for example in a chroot.
		var fs unix.Statfs_t
		if err := unix.Fstatfs(fd, &fs); err != nil || (fs.Type == unix.PROC_SUPER_MAGIC || fs.Type == unix.SYSFS_MAGIC) && !linuxWithin(name, "/proc") {
			_ = unix.Close(fd)
			return failed(unix.EACCES)
		}
		return os.NewFile(uintptr(fd), name), nil
	}
}

// linuxServiceUnits lists the loaded services that the catalogue knows. The
// commands are fixed. Unit names in the second one come from systemd itself.
func linuxServiceUnits(ctx context.Context, show func(context.Context, []string) ([]byte, error)) ([]linuxservices.Unit, error) {
	if show == nil {
		return nil, errLinuxUnit
	}
	raw, err := show(ctx, []string{linuxSystemctl, "--no-ask-password", "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager", "--full"})
	if err != nil {
		return nil, err
	}
	catalogue := linuxservices.Catalogue()
	args := []string{linuxSystemctl, "--no-ask-password", "show", "--property=Id,MainPID,ActiveState", "--"}
	first := len(args)
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[1] != "loaded" || !linuxbinding.Unit(fields[0]) {
			continue
		}
		if slices.ContainsFunc(catalogue, func(s linuxservices.Service) bool { return s.Matches(fields[0]) }) {
			args = append(args, fields[0])
		}
		if len(args) >= first+128 {
			break
		}
	}
	units := []linuxservices.Unit{}
	if len(args) == first {
		return units, nil
	}
	if raw, err = show(ctx, args); err != nil {
		return nil, err
	}
	for block := range strings.SplitSeq(string(raw), "\n\n") {
		var u linuxservices.Unit
		for line := range strings.SplitSeq(block, "\n") {
			switch name, value, _ := strings.Cut(line, "="); name {
			case "Id":
				u.Name = value
			case "MainPID":
				u.PID, _ = strconv.Atoi(value)
			case "ActiveState":
				u.Running = value == "active" || value == "reloading"
			}
		}
		if linuxbinding.Unit(u.Name) {
			units = append(units, u)
		}
	}
	return units, nil
}

type linuxServiceScan struct {
	found    []linuxservices.Found
	complete bool
	systemd  bool
}

func (d linuxDelivery) findServices(ctx context.Context) linuxServiceScan {
	ctx, cancel := clock.WithTimeout(ctx, linuxServicesBudget)
	defer cancel()
	units, err := linuxServiceUnits(ctx, d.files.show)
	reader := &linuxservices.Reader{Root: d.files.scope.root, Open: linuxOpenService(d.files.scope.root)}
	out := linuxServiceScan{systemd: err == nil}
	out.found, out.complete = linuxservices.Discover(ctx, reader, units)
	return out
}

// serviceBlockers says what stands between this place and a delivery. The
// answer is a hint for the operator. A delivery repeats every check.
func (d linuxDelivery) serviceBlockers(f linuxservices.Found, u linuxservices.Use) (kind string, blockers []string) {
	add := func(reason string) {
		if !slices.Contains(blockers, reason) {
			blockers = append(blockers, reason)
		}
	}
	name := f.Unit
	if u.Container != "" {
		if u.Origin == nil || f.Service.Delivery == nil || !f.Service.Delivery.Container {
			return "", []string{linuxservices.BlockContainer}
		}
		if u.Origin.Blocker != "" {
			return "", []string{u.Origin.Blocker}
		}
		name = u.Origin.Unit
	} else if u.Unit != "" {
		name = u.Unit
	}
	grant, granted := d.units[name]
	refusal := f.Service.Refusal(name)
	if u.Container != "" {
		refusal = "" // name is the container, not a unit of the row
	}
	// Without the row's own command, a grant would act on the whole package.
	whole := f.Service.Delivery != nil && len(f.Service.Delivery.Activate) > 0 && grant.Service != f.Service.ID
	// Without the account, nothing would prove what a database loaded.
	whole = whole || f.Service.Delivery != nil && f.Service.Delivery.Local != "" && !grant.mysql(name)
	if refusal == linuxservices.BlockUnit && f.Service.Delivery != nil && granted && (grant.Profile == linuxbinding.Generic || grant.Profile == linuxbinding.PFXUnit) {
		refusal = "" // the administrator named a test for this unit
	}
	if refusal == "" && u.NoCheck {
		refusal = linuxservices.BlockCheck
	}
	// Harbor copies the files with its own script, so only the files count.
	filesOnly := refusal == linuxservices.BlockContainer
	switch {
	case refusal != "" && !filesOnly:
		return "", []string{refusal}
	case u.Layout == linuxservices.LayoutJKS:
		return "", []string{"java_keystore"}
	case u.Layout == linuxservices.LayoutNSS:
		return "", []string{linuxservices.BlockNSS}
	case u.Cert == "":
		return "", []string{"unresolved"}
	case u.Layout == linuxservices.LayoutPKCS12 && f.Service.Delivery.Unchecked():
		return "", []string{linuxservices.BlockCheck} // the profile covers PEM files
	}
	if filesOnly {
		kind = linuxbinding.PEM
		add(refusal)
	} else {
		kind = f.Service.Delivery.Kind
	}
	if granted && grant.Profile == linuxbinding.Generic && kind != linuxbinding.Unchecked {
		kind = linuxbinding.Generic // the administrator chose the general profile
	}
	if u.Layout == linuxservices.LayoutPKCS12 {
		kind = linuxbinding.PFXUnit
	}
	paths := []string{u.Cert}
	if u.Key != "" {
		paths = append(paths, u.Key)
	} else if u.KeyUnknown || u.Layout != linuxservices.LayoutCombined && u.Layout != linuxservices.LayoutPKCS12 {
		add("key_unknown")
	}
	if u.Chain != "" {
		paths = append(paths, u.Chain)
	}
	if u.KeyFirst && f.Service.KeyFirst {
		add("key_order")
	}
	linked := map[string]bool{u.Cert: u.CertFile.Linked, u.Key: u.KeyFile != nil && u.KeyFile.Linked}
	for _, name := range paths {
		switch {
		case linuxWithin(name, "/etc/letsencrypt/live"):
			add("acme_client")
			continue
		case !linuxbinding.Path(name):
			add("path_characters")
			continue
		case linuxReserved(path.Dir(name)):
			add("shared_directory")
			continue
		case linked[name]:
			add("symbolic_link")
			continue
		}
		if file, err := d.files.scope.openLocal(name); err != nil {
			add("directory_access")
		} else {
			file.close()
		}
		if _, ok := d.files.scope.rule(name); !ok {
			add("path_not_allowed")
		}
	}
	params := linuxServiceParams(kind, name, u)
	if filesOnly {
		delete(params, "unit")
		if _, err := linuxbinding.Parse(kind, params); err != nil && len(blockers) == 1 {
			add("file_extension")
		}
		return "", blockers
	}
	if _, err := linuxbinding.Parse(kind, params); err != nil && len(blockers) == 0 && name != "" {
		add("file_extension")
	}
	switch {
	case name == "":
		add("unit_missing")
	case granted && grant.Container != nil && u.Origin != nil &&
		!grant.Container.same(linuxContainer{u.Origin.ID, u.Origin.Project, u.Origin.Service, u.Origin.Quadlet}):
		add(linuxservices.BlockContainerGrant)
	case !granted || grant.Profile != kind || whole:
		add("unit_not_allowed")
	case len(blockers) == 0:
		for name, file := range map[string]*linuxservices.FileInfo{u.Cert: &u.CertFile, u.Key: u.KeyFile} {
			if file != nil && file.Path != "" && d.files.scope.allowOwner(name, file.UID, file.GID, grant) != nil {
				add("owner_not_allowed")
			}
		}
	}
	return kind, blockers
}

// linuxServiceParams is the path part of the binding a consumer would use.
func linuxServiceParams(kind, unit string, u linuxservices.Use) map[string]string {
	out := map[string]string{"unit": unit}
	switch {
	case kind == linuxbinding.PFXUnit:
		out["pkcs12_path"], out["password_secret_id"] = u.Cert, "sec_unset"
	case u.Layout == linuxservices.LayoutCombined:
		out["combined_path"] = u.Cert
	case u.Chain != "" && u.Chain != u.Cert:
		out["certificate_path"], out["chain_path"], out["key_path"] = u.Cert, u.Chain, u.Key
	default:
		out["fullchain_path"], out["key_path"] = u.Cert, u.Key
	}
	return out
}

func linuxFileOwner(f linuxservices.FileInfo) *workerchan.LinuxFileOwner {
	if f.Path == "" || f.UID < 0 || f.GID < 0 {
		return nil
	}
	return &workerchan.LinuxFileOwner{UID: f.UID, GID: f.GID, Mode: fmt.Sprintf("%04o", f.Mode.Perm())}
}

func (d linuxDelivery) serviceReport(ctx context.Context) (*workerchan.LinuxServices, []linuxServiceLeaf) {
	scan := d.findServices(ctx)
	out := &workerchan.LinuxServices{Status: "read", Services: []workerchan.LinuxService{}}
	var leaves []linuxServiceLeaf
	uses := 0
	// Services with a certificate come first, so a limit drops the others.
	slices.SortStableFunc(scan.found, func(a, b linuxservices.Found) int { return min(len(b.Uses), 1) - min(len(a.Uses), 1) })
	for _, f := range scan.found {
		s := workerchan.LinuxService{ID: f.Service.ID, Label: f.Service.Label, Unit: f.Unit, State: "absent", Reasons: f.Reasons, Uses: []workerchan.LinuxServiceUse{}}
		switch {
		case !scan.systemd:
			s.State = "unknown"
		case f.Running:
			s.State = "running"
		case f.Loaded:
			s.State = "stopped"
		}
		if !linuxbinding.Unit(s.Unit) {
			s.Unit = ""
		}
		if delivery := f.Service.Delivery; delivery != nil {
			s.Action, s.Port, s.Check = delivery.Action, delivery.Port, "tls"
			s.ConfigTest = len(delivery.Tests) > 0 || delivery.Local != "" || delivery.Kind != linuxbinding.Generic && !delivery.Unchecked()
			if delivery.Probe != "" {
				s.Check = delivery.Probe
			}
			if delivery.Unchecked() {
				s.Check = "none"
			} else if s.Port == 0 {
				s.Check = "unsupported" // no TCP port that starts TLS in a known way
			}
		}
		for _, u := range f.Uses {
			if uses == workerchan.MaxLinuxServiceUses {
				out.Status = "truncated"
				break
			}
			uses++
			x := workerchan.LinuxServiceUse{Config: u.Config, Line: u.Line, Layout: u.Layout, State: u.State, Certificate: u.Cert, Key: u.Key, Chain: u.Chain,
				Names: u.Names, Port: u.Port, Container: u.Container, CertFile: linuxFileOwner(u.CertFile)}
			if u.KeyFile != nil {
				x.KeyFile = linuxFileOwner(*u.KeyFile)
			}
			if u.Origin != nil {
				x.Unit = u.Origin.Unit
			} else if linuxbinding.Unit(u.Unit) {
				x.Unit = u.Unit
			}
			x.Kind, x.Blockers = d.serviceBlockers(f, u)
			if u.Origin == nil && u.Unit != "" && x.Unit == "" {
				// No unit can have the name of this file. The unit of the
				// service belongs to another file, so nothing may refer to it.
				if x.Kind != "" {
					x.Kind, x.Blockers = "", nil
				}
				x.Blockers = append(x.Blockers, "unit_missing")
			}
			for _, name := range []*string{&x.Config, &x.Certificate, &x.Key, &x.Chain} {
				if *name != "" && !workerchan.ShownPath(*name) {
					*name = ""
					if !slices.Contains(s.Reasons, linuxservices.ReasonCharacters) {
						s.Reasons = append(slices.Clone(s.Reasons), linuxservices.ReasonCharacters)
					}
				}
			}
			if u.Leaf != nil && u.State == linuxservices.StateRead && x.Certificate != "" {
				x.Fingerprint = linuxFingerprint(u.Leaf)
				leaves = append(leaves, linuxServiceLeaf{u.Leaf, x.Certificate})
			}
			s.Uses = append(s.Uses, x)
		}
		if len(s.Reasons) > 0 && out.Status == "read" {
			out.Status = "partial"
		}
		out.Services = append(out.Services, s)
	}
	if !scan.systemd && out.Status == "read" {
		out.Status = "partial"
	}
	if !scan.complete {
		out.Status = "truncated"
	}
	return out, leaves
}

type linuxServiceLeaf struct {
	cert *x509.Certificate
	path string
}

// addServices appends the service report within the space the rest of the
// report leaves, and the certificates it names within what remains then.
func (d linuxDelivery) addServices(ctx context.Context, r *workerchan.InventoryResult, add func(*x509.Certificate, string)) {
	if d.servicesOff {
		r.LinuxServices = &workerchan.LinuxServices{Status: "off", Services: []workerchan.LinuxService{}}
		return
	}
	base, err := json.Marshal(r)
	if err != nil {
		return
	}
	report, leaves := d.serviceReport(ctx)
	space := workerchan.MaxReport - 512 - len(base)
	size := 0
	for {
		raw, err := json.Marshal(report)
		if err != nil {
			return
		}
		if size = len(raw); size <= min(space, workerchan.MaxLinuxServicesBytes) {
			break
		}
		if len(report.Services) == 0 {
			return
		}
		report.Status, report.Services = "truncated", report.Services[:len(report.Services)-1]
	}
	if !report.Valid() {
		r.LinuxServices = &workerchan.LinuxServices{Status: "unavailable", Services: []workerchan.LinuxService{}}
		return
	}
	r.LinuxServices = report
	space -= size
	for _, leaf := range leaves {
		if space -= 192 + len(leaf.path); space < 0 {
			return
		}
		name := leaf.path
		if !linuxbinding.Path(name) {
			name = ""
		}
		add(leaf.cert, name)
	}
}

// linuxUncheckedAction refuses an action that a service without a live check
// ignores, or that does more to its users than the console says.
func linuxUncheckedAction(row *linuxservices.Service, action string) error {
	d := row.Delivery
	switch {
	case action == d.Action:
		return nil
	case d.Confirm != "":
		return fmt.Errorf("every delivery to %s needs a %s, which %s. To accept that, add --action %s", row.Label, d.Action, d.Confirm, d.Action)
	}
	return fmt.Errorf("a delivery to %s only does a %s. A %s would interrupt its users. Omit --action", row.Label, d.Action, action)
}

// linuxServiceGrant turns a catalogue row into the same local unit entry that
// "allow --unit" writes. No argument of the command comes from the caller.
func linuxServiceGrant(row *linuxservices.Service, unit, profile, action string, installed func([]string) bool) (linuxUnit, error) {
	if row == nil {
		return linuxUnit{}, errors.New("unknown service. Run vernimp-agent services for the list")
	}
	if row.Delivery != nil && row.Delivery.Container {
		return linuxUnit{}, errors.New("allow one container with --container NAME, or with --quadlet UNIT for a Podman Quadlet")
	}
	if refusal := row.Refusal(""); refusal != "" {
		return linuxUnit{}, fmt.Errorf("the agent does not deliver to %s: %s", row.Label, linuxBlockerText(refusal))
	}
	if !linuxbinding.Unit(unit) || !row.Matches(unit) || row.Refusal(unit) != "" {
		return linuxUnit{}, fmt.Errorf("specify the unit of %s with --unit: %s", row.Label, strings.Join(row.DeliveryUnits(), ", "))
	}
	if row.Delivery.Confirm != "" || row.Delivery.Unchecked() && action != "" {
		if err := linuxUncheckedAction(row, action); err != nil {
			return linuxUnit{}, err
		}
	}
	if row.Delivery.Unchecked() && profile != "" {
		return linuxUnit{}, fmt.Errorf("--service sets the profile for %s, which covers PEM files only", row.Label)
	}
	out := linuxUnit{Profile: row.Delivery.Kind, Action: row.Delivery.Action}
	switch profile {
	case "":
	case linuxbinding.PFXUnit:
		out.Profile = profile
	default:
		return linuxUnit{}, errors.New("--service sets the profile. Only --profile pkcs12_unit can be added, for a PKCS#12 file")
	}
	if action != "" {
		out.Action = action
	}
	if activate := row.Delivery.Activate; len(activate) > 0 {
		if out.Profile != row.Delivery.Kind || out.Action != row.Delivery.Action {
			return linuxUnit{}, fmt.Errorf("a delivery to %s runs %q. Omit --profile and --action", row.Label, strings.Join(activate, " "))
		}
		for _, needed := range append([][]string{activate}, row.Delivery.Tests...) {
			if !installed(needed) {
				return linuxUnit{}, fmt.Errorf("%s was not found, so the agent cannot deliver to %s", needed[0], row.Label)
			}
		}
		out.Service = row.ID
	}
	if row.Delivery.Local != "" {
		out.Service = row.ID // the account is added by linuxServiceOptions.grant
	}
	switch out.Profile {
	case linuxbinding.HAProxy:
		out.HAProxyConfig = row.Delivery.Config
	case linuxbinding.Generic, linuxbinding.PFXUnit, linuxbinding.Unchecked:
		// Without a validator the test can only require that the service runs.
		out.Test = []string{linuxSystemctl, "is-active", "--quiet", "--", unit}
		if i := slices.IndexFunc(row.Delivery.Tests, installed); i >= 0 {
			out.Test = row.Delivery.Tests[i]
		} else if row.Delivery.Unchecked() && len(row.Delivery.Tests) > 0 {
			// Nothing checks this service later, and the console says that the
			// configuration is tested first.
			return linuxUnit{}, fmt.Errorf("the program that tests the configuration of %s was not found, so the agent cannot deliver to it", row.Label)
		}
	}
	return out, nil
}

// linuxInstalled reports whether the program of a command and every file or
// directory that the command names exist.
func linuxInstalled(test []string) bool {
	info, err := os.Stat(test[0])
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return false
	}
	return !slices.ContainsFunc(test[1:], func(arg string) bool {
		if !path.IsAbs(arg) {
			return false
		}
		info, err := os.Stat(arg)
		return err != nil || !info.Mode().IsRegular() && !info.IsDir()
	})
}

// linuxServiceUnit picks the one loaded unit of a service.
func linuxServiceUnit(ctx context.Context, row *linuxservices.Service, show func(context.Context, []string) ([]byte, error)) (string, error) {
	units, err := linuxServiceUnits(ctx, show)
	if err != nil {
		return "", errors.New("systemd did not list its services. Name the unit with --unit")
	}
	name, matching := linuxservices.SelectUnit(row, units)
	if name == "" {
		return "", fmt.Errorf("%d loaded units match %s. Name one with --unit: %s", len(matching), row.Label, strings.Join(append(matching, row.DeliveryUnits()...), ", "))
	}
	return name, nil
}

func linuxServicesCommand(ctx context.Context, d linuxDelivery, args []string, out io.Writer) error {
	flags := linuxFlags("services")
	asJSON := flags.Bool("json", false, "machine-readable output")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return errors.New("usage: vernimp-agent services [--json]")
	}
	report, _ := d.serviceReport(ctx)
	if *asJSON {
		return linuxPrintJSON(out, report)
	}
	if err := linuxPrintServicesWithScope(out, report, d.files.scope, d.units); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(d.left)) {
		if _, err := fmt.Fprintf(out, "The permission for %s has no effect: this version of the agent needs more for it, or does not know it. Allow the unit again, or remove it with sudo vernimp-agent allow --unit %s --remove\n", name, name); err != nil {
			return err
		}
	}
	return nil
}

func linuxPrintServices(out io.Writer, report *workerchan.LinuxServices) error {
	return linuxPrintServicesWithScope(out, report, linuxScope{}, nil)
}

func linuxPrintServicesWithScope(out io.Writer, report *workerchan.LinuxServices, scope linuxScope, units map[string]linuxUnit) error {
	var b strings.Builder
	if len(report.Services) == 0 {
		b.WriteString("No known service or service configuration was found.\n")
	}
	granted := map[string]bool{}
	for _, s := range report.Services {
		unit := s.Unit
		if unit == "" {
			unit = "no single unit"
		}
		fmt.Fprintf(&b, "%s (%s, %s)\n", s.Label, unit, s.State)
		for _, reason := range s.Reasons {
			fmt.Fprintf(&b, "  Not read completely: %s\n", linuxReasonText(reason))
		}
		if len(s.Uses) == 0 {
			b.WriteString("  No certificate is configured.\n")
		}
		for _, u := range s.Uses {
			name := u.Certificate
			if name == "" {
				name = "path not known"
			}
			fmt.Fprintf(&b, "  Certificate  %q (%s)\n", name, strings.ReplaceAll(u.State, "_", " "))
			if u.Key != "" {
				fmt.Fprintf(&b, "    Key        %q\n", u.Key)
			}
			if u.Config != "" {
				fmt.Fprintf(&b, "    Set in     %q line %d\n", u.Config, u.Line)
			}
			if u.Container != "" {
				fmt.Fprintf(&b, "    Container  %s\n", u.Container)
			}
			if len(u.Blockers) == 0 {
				b.WriteString("    The local scope allows a delivery.\n")
				if u.Container != "" {
					b.WriteString("    A delivery restarts this container. It is unavailable for a short time.\n")
				}
			}
			if s.Check == "none" && u.Kind == linuxbinding.Unchecked {
				b.WriteString("    VERNIMP cannot see over the network which certificate this service uses, so a delivery is never verified.\n")
				if row := linuxservices.Lookup(s.ID); row != nil && row.Delivery != nil && row.Delivery.Local == linuxservices.LocalMySQL {
					b.WriteString("    The agent loads the files with ALTER INSTANCE RELOAD TLS or FLUSH LOCAL SSL, which keeps the connections, and checks on the local socket that the server presents the new certificate. If not, it tries to restore the previous files. If the result is unclear, it writes nothing more until that is settled.\n")
				}
			}
			for _, other := range s.Uses {
				if u.Container == "" && u.Unit != "" && len(u.Blockers) == 0 && other.Unit != "" && other.Unit != u.Unit && other.Certificate == u.Certificate {
					fmt.Fprintf(&b, "    %s reads the same file and is not restarted.\n", other.Unit)
				}
				if u.Container != "" && len(u.Blockers) == 0 && other.Container != u.Container && other.Certificate == u.Certificate {
					fmt.Fprintf(&b, "    Container %s reads the same file and is not restarted.\n", other.Container)
				}
			}
			for _, blocker := range u.Blockers {
				switch blocker {
				case "path_not_allowed":
					for _, command := range linuxPathCommandsForScope(u, scope) {
						if !granted[command] {
							granted[command] = true
							fmt.Fprintf(&b, "    To allow   sudo %s\n", command)
						}
					}
				case "unit_not_allowed", linuxservices.BlockContainerGrant:
					unitName := u.Unit
					if unitName == "" && u.Container == "" {
						unitName = s.Unit
					}
					if blocker == "unit_not_allowed" && unitName != "" {
						if _, exists := units[unitName]; exists {
							fmt.Fprintf(&b, "    %s is already allowed for another use. Run sudo vernimp-agent status, then add --replace if you want to replace it.\n", unitName)
							continue
						}
					}
					command := "vernimp-agent allow --service " + s.ID + " --unit " + s.Unit
					if u.Container != "" {
						command = linuxContainerCommand(u.Unit)
					} else if u.Unit != "" {
						command = "vernimp-agent allow --service " + s.ID + " --unit " + u.Unit
					}
					if row := linuxservices.Lookup(s.ID); row != nil && row.Delivery != nil && row.Delivery.Confirm != "" {
						command += " --action " + row.Delivery.Action
						fmt.Fprintf(&b, "    Every delivery needs a %s, which %s.\n", row.Delivery.Action, row.Delivery.Confirm)
					} else if u.Kind == linuxbinding.PFXUnit {
						command += " --profile pkcs12_unit"
					}
					if blocker == linuxservices.BlockContainerGrant {
						fmt.Fprintf(&b, "    No delivery: %s\n", linuxBlockerText(blocker))
					}
					if !granted[command] {
						granted[command] = true
						fmt.Fprintf(&b, "    To allow   sudo %s\n", command)
					}
				default:
					fmt.Fprintf(&b, "    No delivery: %s\n", linuxBlockerText(blocker))
				}
			}
		}
	}
	switch report.Status {
	case "truncated":
		b.WriteString("The list is incomplete: a limit was reached.\n")
	case "partial":
		b.WriteString("Parts of the configuration were not read. The list can be incomplete.\n")
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func linuxContainerCommand(unit string) string {
	if name := linuxservices.ContainerName(unit); name != "" {
		return "vernimp-agent allow --container " + name
	}
	return "vernimp-agent allow --quadlet " + unit
}

func linuxPathCommands(u workerchan.LinuxServiceUse) []string {
	return linuxPathCommandsForScope(u, linuxScope{})
}

func linuxPathCommandsForScope(u workerchan.LinuxServiceUse, scope linuxScope) (commands []string) {
	type owners struct{ uids, gids []int }
	dirs := map[string]owners{}
	var order []string
	for _, f := range []struct {
		name string
		file *workerchan.LinuxFileOwner
	}{{u.Certificate, u.CertFile}, {u.Key, u.KeyFile}, {u.Chain, nil}} {
		if f.name == "" || !linuxbinding.Path(f.name) {
			continue
		}
		if _, allowed := scope.rule(f.name); allowed {
			continue
		}
		dir := path.Dir(f.name)
		o, known := dirs[dir]
		if !known {
			order = append(order, dir)
		}
		if f.file != nil {
			o.uids, o.gids = append(o.uids, f.file.UID), append(o.gids, f.file.GID)
		}
		dirs[dir] = o
	}
	for _, dir := range order {
		command := "vernimp-agent allow --path " + dir
		if uids, gids := linuxIDList(dirs[dir].uids), linuxIDList(dirs[dir].gids); uids != "0" || gids != "0" {
			command += " --uids " + uids + " --gids " + gids
		}
		commands = append(commands, command)
	}
	return commands
}

// linuxIDList lists every distinct ID and root, which owns what the agent
// writes by default.
func linuxIDList(ids []int) string {
	ids = append([]int{0}, ids...)
	slices.Sort(ids)
	var text []string
	for _, id := range slices.Compact(ids) {
		text = append(text, strconv.Itoa(id))
	}
	return strings.Join(text, ",")
}

func linuxReasonText(reason string) string {
	switch reason {
	case linuxservices.ReasonVariable:
		return "a value uses a variable"
	case linuxservices.ReasonInclude:
		return "an included file is missing"
	case linuxservices.ReasonUnreadable:
		return "a configuration file cannot be read"
	case linuxservices.ReasonSyntax:
		return "a file has an unexpected syntax"
	case linuxservices.ReasonLimit:
		return "a size, count or time limit was reached"
	case linuxservices.ReasonRelative:
		return "a relative path has no known directory"
	case linuxservices.ReasonCommand:
		return "part of the configuration comes from a command"
	case linuxservices.ReasonOtherFormat:
		return "TLS can also be set in a file of another format"
	case linuxservices.ReasonNoConfig:
		return "the service runs, but its configuration was not found"
	case linuxservices.ReasonKeyUnmatched:
		return "the private key of a certificate is not clear"
	case linuxservices.ReasonHome:
		return "the agent has no access to home directories"
	case linuxservices.ReasonSource:
		return "a certificate comes from another source"
	case linuxservices.ReasonCharacters:
		return "a path contains characters that cannot be shown"
	}
	return reason
}

func linuxBlockerText(blocker string) string {
	switch blocker {
	case linuxservices.BlockAdapter:
		return "add it in the console as its own connection type"
	case linuxservices.BlockOwnCA:
		return "the service renews this certificate from its own CA"
	case linuxservices.BlockNSS:
		return "the certificate is in an NSS database, which the agent neither reads nor changes. Monitor the LDAPS port in VERNIMP to get expiry warnings"
	case linuxservices.BlockContainer:
		return "a script of the service copies the file into its containers. The console has the steps for the host"
	case linuxservices.BlockContainerName:
		return "the name of the container does not fit a grant"
	case linuxservices.BlockContainerOwner:
		return "Swarm or Kubernetes manages the container and replaces it. Deliver the certificate there"
	case linuxservices.BlockContainerState:
		return "the container does not run, and a delivery does not start it"
	case linuxservices.BlockContainerGrant:
		return "another container has this name now. Check it, then allow it again"
	case linuxservices.BlockContainerCopy:
		return "Harbor writes this file itself. Use the certificate that harbor.yml names"
	case linuxservices.BlockContainerStop:
		return "the container has a stop timeout above 15 seconds, and the agent cannot wait that long"
	case linuxservices.BlockActivation:
		return "activation needs a command other than systemd"
	case linuxservices.BlockUnit:
		return "the agent has no verified test and activation for this unit"
	case linuxservices.BlockCheck:
		return "VERNIMP cannot check this certificate over the network"
	case "java_keystore":
		return "JKS is not supported. Convert the keystore to PKCS#12"
	case "shared_directory":
		return "the directory is reserved. Use a directory for this service"
	case "symbolic_link":
		return "the path contains a symbolic link"
	case "directory_access":
		return "the directory or file must belong to root, without write access for others"
	case "path_characters":
		return "the path contains characters that a delivery refuses"
	case "file_extension":
		return "the file name needs the extension .pem, .crt, .cer, .cert or .key, or .p12 or .pfx for PKCS#12"
	case "key_unknown":
		return "the configuration does not name a private key file"
	case "key_order":
		return "the service needs the key before the certificate in this file"
	case "acme_client":
		return "an ACME client on this host manages these files"
	case "owner_not_allowed":
		return "the file owner is outside the allowed scope"
	case "unit_missing":
		return "no single systemd unit was found"
	case "unresolved":
		return "the path is not known"
	}
	return blocker
}

// linuxAllowService applies --service and --service-inspection to the options
// of the allow command.
type linuxServiceOptions struct {
	id, unit, profile, action string
	// user is the account of --database-account, or "" for the dedicated one.
	user string
	// account signs in to MySQL or MariaDB as user; nil means the server of
	// this computer.
	account func(ctx context.Context, unit, user string) error
}

func (o linuxServiceOptions) grant(ctx context.Context, show func(context.Context, []string) ([]byte, error), installed func([]string) bool) (string, linuxUnit, error) {
	if installed == nil {
		installed = linuxInstalled
	}
	row := linuxservices.Lookup(o.id)
	name := o.unit
	if row != nil && row.Refusal("") == "" && name == "" {
		var err error
		if name, err = linuxServiceUnit(ctx, row, show); err != nil {
			return "", linuxUnit{}, err
		}
	}
	unit, err := linuxServiceGrant(row, name, o.profile, o.action, installed)
	if err != nil {
		return name, unit, err
	}
	if row.Delivery.Local != linuxservices.LocalMySQL {
		if o.user != "" {
			return name, unit, errors.New("--database-account applies only to --service mysql")
		}
		return name, unit, nil
	}
	unit.Account = o.user
	if unit.Account == "" {
		unit.Account = mysqlwire.Dedicated
	}
	if !slices.Contains(mysqlwire.Accounts(), unit.Account) {
		return name, unit, fmt.Errorf("--database-account is one of: %s", strings.Join(mysqlwire.Accounts(), ", "))
	}
	account := o.account
	if account == nil {
		m := linuxSystemMySQL()
		m.show = show
		account = m.account
	}
	return name, unit, account(ctx, name, unit.Account)
}

func linuxFlagSet(flags *flag.FlagSet, name string) bool {
	set := false
	flags.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}
