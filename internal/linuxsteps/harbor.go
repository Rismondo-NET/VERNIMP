package linuxsteps

import (
	"path"
	"slices"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const harborID = "harbor"

// harborRefusal says why the steps for Harbor cannot be filled in.
func (j *job) harborRefusal() string {
	u := j.use
	switch {
	// The commands run a script beside this file as root. The path comes from
	// the host, so only the installation directory in the catalogue is accepted.
	case !slices.Contains(j.service.Configs, u.Config):
		return "The place of harbor.yml is not known, so the steps are not known."
	case u.Layout != linuxservices.LayoutPEM || u.Key == "" || u.Key == u.Certificate || u.Chain != "":
		return "Harbor needs a PEM file with the certificate and its chain, and a separate file with the key. Set them in harbor.yml, then inspect the computer again."
	case u.CertFile == nil || u.KeyFile == nil:
		return "The agent could not read the owner and mode of the current files. Check that they exist, then inspect the computer again."
	}
	return ""
}

// harbor delivers the files that harbor.yml names. The script of Harbor
// copies them, and a person runs it, because it applies the whole harbor.yml
// and stops all of Harbor.
func (j *job) harbor(report *workerchan.LinuxServices, scope *linuxbinding.HostScope, uids, gids []int) []Step {
	u, dir := j.use, path.Dir(j.use.Config)
	compose := func(args ...string) string {
		return sudo(append([]string{"docker", "compose", "-f", dir + "/docker-compose.yml"}, args...)...)
	}
	cert, key := u.Certificate, u.Key
	var steps []Step
	grant := Step{Title: "Allow the agent to write the files",
		Text: "This gives the agent write access to the directory of the files. It cannot run the script of Harbor or restart its containers. It does not start a delivery.",
		Undo: &Undo{Text: "Withdraw the permission."}}
	var held []string
	heldUIDs, heldGIDs := []int{0}, []int{0}
	allow := func(dir string, u, g []int) {
		if scope != nil && scope.CoversDirectory(dir) {
			held = append(held, dir)
			heldUIDs = append(heldUIDs, u...)
			heldGIDs = append(heldGIDs, g...)
			return
		}
		args := []string{"vernimp-agent", "allow", "--path", dir}
		if owner, group := idList(u), idList(g); owner != "0" || group != "0" {
			args = append(args, "--uids", owner, "--gids", group)
		}
		grant.Commands = append(grant.Commands, Command{Command: sudo(args...)})
		grant.Undo.Commands = append(grant.Undo.Commands, sudo("vernimp-agent", "allow", "--remove", "--path", dir))
	}
	if len(j.files) > 0 {
		cert, key = j.files[0].to, j.files[1].to
		own := directory(harborID)
		change := j.configure()
		change.Text = "First save a copy of harbor.yml. Then open the file as root and make the changes in the table. Harbor does not change until its script runs."
		steps = append(steps, Step{Title: "Create a directory for the certificate files",
			Text:     "The agent writes only into directories that belong to root. Harbor does not use this one yet.",
			Commands: []Command{{Command: sudo("install", "-d", "-o", "root", "-g", "root", "-m", "0755", "--", own)}},
			Undo:     &Undo{Text: "Remove the directory. The command refuses if it still holds files.", Commands: []string{sudo("rmdir", "--", own)}},
		}, j.copy(), change)
		allow(own, uids, gids)
	} else {
		type ids struct{ uids, gids []int }
		dirs, order := map[string]ids{}, []string{}
		for _, f := range []struct {
			name  string
			owner *workerchan.LinuxFileOwner
		}{{cert, u.CertFile}, {key, u.KeyFile}} {
			at := path.Dir(f.name)
			known, ok := dirs[at]
			if !ok {
				known, order = ids{[]int{0}, []int{0}}, append(order, at)
			}
			dirs[at] = ids{append(known.uids, f.owner.UID), append(known.gids, f.owner.GID)}
		}
		for _, at := range order {
			slices.Sort(dirs[at].uids)
			slices.Sort(dirs[at].gids)
			allow(at, slices.Compact(dirs[at].uids), slices.Compact(dirs[at].gids))
		}
	}
	if len(grant.Commands) == 0 && len(held) > 0 {
		grant = Step{
			Title: "Check the existing permission",
			Text: plainList(held) + " " + isAre(held) + " already allowed on this computer. Check with the command below that the existing rule allows the owners of these files (" + ownerSummary(heldUIDs, heldGIDs) + "). " +
				replaces,
			Commands: []Command{{Command: sudo("vernimp-agent", "status")}},
		}
	} else if len(held) > 0 {
		grant.Text += " " + plainList(held) + " " + isAre(held) + " already allowed on this computer, so no allow command is listed for it. Check with sudo vernimp-agent status that the existing rule allows the owners of these files (" + ownerSummary(heldUIDs, heldGIDs) + ")."
		grant.Commands = append(grant.Commands, Command{Text: "Check the existing permission.", Command: sudo("vernimp-agent", "status")})
	}
	steps = append(steps, grant, Step{Title: "Set up the delivery in VERNIMP",
		Text: "Add a place of the type Linux PEM certificate and key files, with " + cert + " for the certificate with its chain and " + key + " for the key. Then deliver. VERNIMP writes the files and does not restart Harbor, so Harbor keeps the previous certificate until the next step."})
	run := Step{Title: "After each delivery, let Harbor read the new files",
		Text: "Do this after every renewal too. The script applies every change in harbor.yml since its last run, not only the certificate, and it writes the configuration of Harbor again. Changes that somebody made in the generated files are lost. " +
			"Harbor is then unavailable until all of its containers run again. Continue only if each command succeeds.",
		Commands: []Command{
			{Text: "See whether Harbor was installed with the scanner Trivy. A line in the answer means yes.", Command: sudo("grep", "-n", "container_name: trivy-adapter", "--", dir+"/docker-compose.yml")},
			{Text: "Without Trivy: copy the certificate and write the configuration.", Command: sudo("sh", "-c", "cd "+quote(dir)+" && ./prepare")},
			{Text: "With Trivy, use this command instead. Without the option, the script removes Trivy from Harbor.", Command: sudo("sh", "-c", "cd "+quote(dir)+" && ./prepare --with-trivy")},
			{Text: "Stop Harbor and remove its containers. The data stays in the data directory of Harbor.", Command: compose("down")},
			{Text: "Start Harbor again.", Command: compose("up", "-d")},
			{Text: "Check that every container runs.", Command: compose("ps")},
		},
		Undo: &Undo{Text: "Roll the delivery back in VERNIMP, which restores the previous files. Then run the commands of this step again."}}
	if len(u.Names) > 0 && u.Port > 0 {
		at := u.Names[0] + ":" + strconv.Itoa(u.Port)
		run.Commands = append(run.Commands, Command{Text: "Compare the fingerprint with the version in VERNIMP.",
			Command: "openssl s_client -connect " + quote(at) + " -servername " + quote(u.Names[0]) + " </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 -enddate"})
	}
	retire := j.retire(report)
	retire.Title = "After the first renewal with Harbor, stop the previous one"
	retire.Text = "Wait until Harbor presents the new certificate." + retire.Text[len("Wait until the live check in VERNIMP has verified the first delivery."):]
	return append(steps, run, retire)
}
