//go:build linux

// Package deploy embeds the Linux agent's own installation units.
package deploy

import "embed"

// AgentUnits contains the units installed by vernimp-agent install.
//
//go:embed vernimp-agent.service vernimp-agent-watchdog.service vernimp-agent-watchdog.path vernimp-config-test@.service
var AgentUnits embed.FS
