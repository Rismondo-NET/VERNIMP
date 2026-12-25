package cause

import "strings"

// HostScript is the complete command for one of the agent's scripts for administrators
// on a Windows computer. It has to run in an elevated console. The agent service keeps
// the scripts of its own version in this folder. The console builds the same command
// with hostScript in web/static/causes.js.
func HostScript(name string, options ...string) string {
	return strings.Join(append([]string{`powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\` + name + `.ps1"`}, options...), " ")
}
