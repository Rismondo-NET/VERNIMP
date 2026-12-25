package linuxservices

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Blockers of a single container.
const (
	BlockContainerName  = "container_name"          // the name does not fit a grant
	BlockContainerOwner = "container_managed"       // Swarm or Kubernetes replaces it
	BlockContainerState = "container_stopped"       // a delivery never starts a container
	BlockContainerGrant = "container_changed"       // the grant names another container
	BlockContainerCopy  = "container_copy"          // Harbor writes these files itself
	BlockContainerStop  = "container_stop_timeout"  // the agent cannot wait for it
	ContainerUnitPrefix = "vernimp-container@"      // stands for a container where a binding names a unit
	QuadletDir          = "/etc/containers/systemd" // units of the system, not of an account
	MaxStopTimeout      = 15                        // seconds, half of what the root service has
)

// Container is a container that reads a certificate from the host. Its values
// come from the container engine and are data: none becomes part of a command
// before a root administrator allowed the container by name.
type Container struct {
	Unit             string // what a binding names, empty if it cannot
	ID               string
	Project, Service string // Compose
	Quadlet          string // definition of the systemd unit
	Blocker          string
}

// Mount is a place inside a container. Source is empty if it is not a file or
// directory of the host, such as a named volume, which can cover one that is.
type Mount struct{ Source, Destination string }

// DockerConfig is what identifies a container. The same object of Docker also
// holds environment variables and other labels, which can contain passwords.
type DockerConfig struct {
	Image       string
	StopTimeout *int
	Labels      struct {
		Project   string `json:"com.docker.compose.project"`
		Service   string `json:"com.docker.compose.service"`
		OneOff    string `json:"com.docker.compose.oneoff"`
		SwarmTask string `json:"com.docker.swarm.task.id"`
		Pod       string `json:"io.kubernetes.pod.name"`
	}
}

// Blocker says why this container is never restarted, or "".
func (c DockerConfig) Blocker() string {
	switch {
	case c.Labels.SwarmTask != "" || c.Labels.Pod != "":
		return BlockContainerOwner
	case strings.Contains("/"+c.Image, "/goharbor/"):
		return BlockContainerCopy
	case c.StopTimeout != nil && (*c.StopTimeout < 0 || *c.StopTimeout > MaxStopTimeout):
		return BlockContainerStop
	}
	return ""
}

var (
	containerName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,82}$`)
	quadletUnit   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9:_.-]{0,100}\.service$`)
)

// ContainerUnit is the name that a binding uses for a Docker container, or ""
// if the container name does not fit.
func ContainerUnit(name string) string {
	if !containerName.MatchString(name) {
		return ""
	}
	return ContainerUnitPrefix + name + ".service"
}

// ContainerName is the reverse of ContainerUnit.
func ContainerName(unit string) string {
	name, ok := strings.CutPrefix(strings.TrimSuffix(unit, ".service"), ContainerUnitPrefix)
	if !ok || ContainerUnit(name) != unit {
		return ""
	}
	return name
}

// QuadletUnit reports whether a unit name can belong to one Quadlet container.
// A template makes several containers, so its units do not count.
func QuadletUnit(unit string) bool { return quadletUnit.MatchString(unit) }

// shownContainer makes a name safe to show. A name that this changes has no
// unit, so nothing is ever delivered under the changed name.
func shownContainer(name string) string {
	name = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, name)
	name = strings.TrimLeft(name, "_.-")
	if name == "" {
		return "unnamed"
	}
	return name[:min(len(name), 128)]
}

// Mounted reports whether a container sees this file of the host. Another
// mount can cover the same place inside the container.
func Mounted(name string, mounts []Mount) bool {
	return slices.ContainsFunc(mounts, func(m Mount) bool {
		rest, ok := below(name, m.Source)
		if !ok || !path.IsAbs(m.Destination) {
			return false
		}
		inside := path.Join(m.Destination, rest)
		return !slices.ContainsFunc(mounts, func(other Mount) bool {
			_, covers := below(inside, other.Destination)
			return covers && len(path.Clean(other.Destination)) > len(path.Clean(m.Destination))
		})
	})
}

// below returns the part of name under dir, which is empty for dir itself.
func below(name, dir string) (string, bool) {
	if !path.IsAbs(name) || !path.IsAbs(dir) {
		return "", false
	}
	name, dir = path.Clean(name), path.Clean(dir)
	if name == dir {
		return "", true
	}
	return strings.CutPrefix(name, strings.TrimSuffix(dir, "/")+"/")
}

// Quadlet is the part of a .container file that says which files of the host
// the container reads. Other kinds of mounts are not in the list.
type Quadlet struct {
	Unit   string // empty if the file does not make one unit of a known name
	Mounts []Mount
	Port   int
}

// ParseQuadlet reads the .container file with this path.
func ParseQuadlet(name string, data []byte) Quadlet {
	var q Quadlet
	unit := strings.TrimSuffix(path.Base(name), ".container")
	ports := map[string]int{}
	section := ""
	for line := range strings.SplitSeq(string(data), "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "[") {
			section = line
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section != "[Container]" || line[0] == '#' || line[0] == ';' {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "ServiceName":
			unit = value
		case "Volume":
			source, rest, ok := strings.Cut(value, ":")
			destination, _, _ := strings.Cut(rest, ":")
			if !ok {
				source, destination = "", value // an anonymous volume
			} else if !path.IsAbs(source) || strings.Contains(source, "%") {
				source = ""
			}
			q.Mounts = append(q.Mounts, Mount{source, destination})
		case "PublishPort":
			published, protocol, _ := strings.Cut(value, "/")
			at := strings.LastIndexByte(published, ':')
			if at > 0 && protocol != "udp" {
				ports[published[at+1:]] = lastPort(published[:at])
			}
		}
	}
	if unit += ".service"; QuadletUnit(unit) {
		q.Unit = unit
	}
	q.Port = tlsPort(ports)
	return q
}

// tlsPort picks the published port that most likely speaks TLS. It only
// prefills a form.
func tlsPort(published map[string]int) int {
	for _, usual := range []string{"443", "8443"} {
		if port := published[usual]; port != 0 {
			return port
		}
	}
	if len(published) == 1 {
		for _, port := range published {
			return port
		}
	}
	return 0
}

// containerMounts lists certificates that Docker containers and Podman
// Quadlets read from the host.
func containerMounts(s *scan) {
	configs, more, err := s.files.glob(s.ctx, "/var/lib/docker/containers/*/config.v2.json")
	if more {
		s.note(ReasonLimit)
	}
	if err != nil && !missing(err) {
		s.failed(err)
	}
	for _, file := range configs {
		data, _, err := s.files.read(file, maxConfigBytes)
		if err != nil {
			s.failed(err)
			continue
		}
		var container struct {
			ID, Name        string
			State           struct{ Running, Paused bool }
			Config          DockerConfig
			MountPoints     map[string]struct{ Type, Source string }
			NetworkSettings struct {
				Ports map[string][]struct{ HostPort string }
			}
		}
		err = json.Unmarshal(data, &container)
		clear(data)
		if err != nil {
			s.note(ReasonSyntax)
			continue
		}
		var mounts []Mount
		for destination, m := range container.MountPoints {
			if m.Type != "bind" {
				m.Source = ""
			}
			mounts = append(mounts, Mount{m.Source, destination})
		}
		slices.SortFunc(mounts, func(a, b Mount) int {
			return strings.Compare(a.Source+"\x00"+a.Destination, b.Source+"\x00"+b.Destination)
		})
		ports := map[string]int{}
		for inside, published := range container.NetworkSettings.Ports {
			port, protocol, _ := strings.Cut(inside, "/")
			if protocol == "tcp" && len(published) > 0 {
				ports[port], _ = strconv.Atoi(published[0].HostPort)
			}
		}
		name := strings.TrimPrefix(container.Name, "/")
		c := Container{Unit: ContainerUnit(name), ID: container.ID, Project: container.Config.Labels.Project, Service: container.Config.Labels.Service, Blocker: container.Config.Blocker()}
		switch {
		case c.Blocker != "":
		case c.Unit == "":
			c.Blocker = BlockContainerName
		case !container.State.Running || container.State.Paused:
			c.Blocker = BlockContainerState
		}
		s.mounts(name, file, mounts, validPort(tlsPort(ports)), &c)
	}
	units, _, err := s.files.glob(s.ctx, QuadletDir+"/*.container")
	if err != nil {
		return
	}
	for _, file := range units {
		data, _, err := s.files.read(file, maxConfigBytes)
		if err != nil {
			s.failed(err)
			continue
		}
		q := ParseQuadlet(file, data)
		clear(data)
		c := Container{Unit: q.Unit, Quadlet: file}
		if c.Unit == "" {
			c.Blocker = BlockContainerName
		}
		s.mounts(strings.TrimSuffix(path.Base(file), ".container"), file, q.Mounts, q.Port, &c)
	}
}

func validPort(port int) int {
	if port < 1 || port > 65535 {
		return 0
	}
	return port
}

func (s *scan) mounts(name, config string, mounts []Mount, port int, container *Container) {
	isCertificate := func(name string) bool {
		return slices.Contains([]string{".pem", ".crt", ".cer", ".cert"}, strings.ToLower(path.Ext(name)))
	}
	for _, mount := range mounts {
		if mount.Source == "" {
			continue
		}
		info, err := s.files.resolve(mount.Source)
		if err != nil {
			continue
		}
		names := []string{mount.Source}
		if info.Dir {
			entries, _, err := s.files.list(mount.Source)
			// A data directory with many files is not a certificate mount.
			if err != nil || len(entries) > maxUses {
				continue
			}
			names = names[:0]
			for _, entry := range entries {
				names = append(names, path.Join(mount.Source, entry))
			}
		}
		for _, file := range names {
			if !isCertificate(file) {
				continue
			}
			m, info := s.files.readMaterial(file)
			if m.leaf == nil {
				continue
			}
			u := Use{Config: config, Layout: m.layout, Cert: file, Leaf: m.leaf, CertFile: info, Port: port, Container: shownContainer(name), Origin: container}
			// A key that the container does not see is not its key.
			if key := strings.TrimSuffix(file, path.Ext(file)) + ".key"; m.layout == LayoutPEM && Mounted(key, mounts) {
				if file, err := s.files.resolve(key); err == nil && !file.Dir {
					u.Key, u.KeyFile = key, &file
				}
			}
			m.keyed(u)
			if u.State = m.state; u.State != StateRead {
				continue // CA bundles and keys are not server certificates
			}
			s.append(u)
		}
	}
}
