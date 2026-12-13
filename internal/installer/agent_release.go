package installer

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
)

const AgentBinary = agentrelease.Binary

func linuxAgentArch(name string) string {
	switch name {
	case agentrelease.LinuxAMD64:
		return "amd64"
	case agentrelease.LinuxARM64:
		return "arm64"
	default:
		return ""
	}
}

func (m manifest) validateAgent() error {
	hash, present := m.Files[AgentBinary]
	_, amd64 := m.Files[agentrelease.LinuxAMD64]
	_, arm64 := m.Files[agentrelease.LinuxARM64]
	if amd64 != arm64 || (amd64 && !present) {
		return errors.New("incomplete multi-platform agent release")
	}
	if !present && m.AgentVersion == "" {
		return nil // releases from before the binary agent
	}
	if !agentrelease.ValidSHA256(hash) || !agentrelease.ValidVersion(m.AgentVersion) {
		return errors.New("invalid agent version or SHA-256 in release manifest")
	}
	if !bytes.Contains([]byte(m.Version), []byte("-dev.")) {
		if m.AgentVersion == m.Version {
			return nil
		}
	} else {
		id := m.Commit
		if m.Dirty {
			id = m.DirtyDigest
		}
		if len(id) >= 12 && m.AgentVersion == "0.0.0-dev."+id[:12] {
			return nil
		}
	}
	return errors.New("agent version does not match the release")
}

func windowsAMD64(data []byte) bool {
	if len(data) < 70 || len(data) > agentrelease.MaxBinary || !bytes.HasPrefix(data, []byte("MZ")) {
		return false
	}
	off := int64(binary.LittleEndian.Uint32(data[60:]))
	return off >= 64 && off <= int64(len(data)-6) && string(data[off:off+4]) == "PE\x00\x00" &&
		binary.LittleEndian.Uint16(data[off+4:]) == 0x8664
}
