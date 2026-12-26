package linuxsteps

import (
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
)

// container is one container that reads the files of a job.
type container struct {
	name, unit string
	definition string // of a Quadlet, empty for Docker
	changed    bool   // the permission names an earlier container
}

func (c container) allow() []string {
	if c.definition != "" {
		return []string{"vernimp-agent", "allow", "--quadlet", c.unit}
	}
	return []string{"vernimp-agent", "allow", "--container", c.name}
}

// containers lists every container that a grant can name, once per place.
func (j *job) containers() (out []container) {
	for _, u := range j.places {
		c := container{name: linuxservices.ContainerName(u.Unit), unit: u.Unit, changed: slices.Contains(u.Blockers, linuxservices.BlockContainerGrant)}
		if c.name == "" && linuxservices.QuadletUnit(u.Unit) && strings.HasPrefix(u.Config, linuxservices.QuadletDir+"/") {
			c.name, c.definition = u.Container, u.Config
		}
		if c.name != "" {
			out = append(out, c)
		}
	}
	return out
}

func shownContainers(all []container) string {
	names := make([]string, len(all))
	for i, c := range all {
		names[i] = c.name
	}
	if len(names) == 1 {
		return "the container " + names[0]
	}
	return "the containers " + strings.Join(names, ", ")
}

func (c container) inspect(format string) string {
	return sudo("docker", "container", "inspect", "--format", format, "--", c.name)
}

// mount puts the new files at the places where the container reads the
// current ones, so that nothing changes inside the container.
func (j *job) mount() Step {
	all := j.containers()
	step := Step{Title: "Mount the new files in place of the current ones",
		Text: "Change the definition of " + shownContainers(all) + ". That is a Compose file, a .container file or your own docker run command. Mount each new file, read-only, at the path where the container reads the current one. " +
			"If the definition mounts the whole directory, keep that line and add one line for each new file. The paths inside the container stay the same, so its own configuration does not change. " +
			"A certificate that is part of the image, or in a named volume, cannot be delivered. The running container does not change until the next step.",
		Undo: &Undo{Text: "Put the previous mounts back in the same place."}}
	for _, c := range all {
		place := c.definition
		if place == "" {
			place = "Definition of " + c.name
			step.Commands = append(step.Commands,
				Command{Text: "Show the mounts of " + c.name + ". Destination is the path inside the container.", Command: c.inspect("{{json .Mounts}}")},
				Command{Text: "Show the Compose file of " + c.name + ". The answer is empty if the container does not come from Compose.", Command: c.inspect(`{{index .Config.Labels "com.docker.compose.project.config_files"}}`)})
		} else {
			saved := savedCopy(c.definition)
			step.Commands = append(step.Commands,
				Command{Text: "Save " + c.definition + ".", Command: sudo("test", "!", "-e", saved) + " && " + sudo("cp", "-p", "--", c.definition, saved)},
				Command{Text: "Show the mounts of " + c.name + ".", Command: sudo("grep", "-nH", "-e", "^Volume=", "--", c.definition)})
			step.Undo.Commands = append(step.Undo.Commands, sudo("cp", "--", saved, c.definition))
		}
		for _, f := range j.files {
			if line := (Line{File: place, Current: f.from, New: f.to}); !slices.Contains(step.Lines, line) {
				step.Lines = append(step.Lines, line)
			}
		}
	}
	return step
}

func (j *job) recreate() Step {
	all := j.containers()
	step := Step{Title: "Create the container again",
		Text: "New mounts need a new container. This interrupts " + shownContainers(all) + " for a short time. Clients see the same certificate as before. Data that is only inside the container, not in a mount or volume, is lost.",
		Undo: &Undo{Text: "Undo the change in the definition, then create the container again in the same way."}}
	for _, c := range all {
		if c.definition == "" {
			step.Commands = append(step.Commands,
				Command{Text: "For " + c.name + ", run this in the directory of its Compose file. It also applies every other pending change in that file. Without Compose, remove the container and run your docker run command again.", Command: "sudo docker compose up -d"},
				Command{Text: "Check that it runs.", Command: c.inspect("{{.State.Status}}")})
			continue
		}
		step.Commands = append(step.Commands,
			Command{Text: "Read the changed definition of " + c.name + ".", Command: sudo("systemctl", "daemon-reload")},
			Command{Text: "Create the container again.", Command: sudo("systemctl", "restart", "--", c.unit)},
			Command{Text: "Check that it runs.", Command: sudo("systemctl", "is-active", "--", c.unit)})
	}
	return step
}
