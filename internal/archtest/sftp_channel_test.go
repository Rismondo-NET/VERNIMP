package archtest

import "testing"

func TestSFTPChannelBoundary(t *testing.T) {
	for _, path := range []string{"internal/sshfiles/reader.go", "internal/sshfiles/other.go", "internal/example/client.go"} {
		for i, call := range []string{
			`client.OpenChannel("session", nil)`,
			`channel.SendRequest("subsystem", true, []byte("\x00\x00\x00\x04sftp"))`,
			`client.OpenChannel("direct-tcpip", nil)`, `client.OpenChannel(kind,nil)`, `client.OpenChannel("session",data)`,
			`channel.SendRequest("subsystem",true,data)`, `channel.SendRequest("subsystem",true,[]byte("\x00\x00\x00\x04exec"))`,
			`channel.SendRequest("exec",true,data)`, `channel.SendRequest("pty-req",true,data)`, `channel.SendRequest("env",true,data)`,
			`channel.SendRequest("shell",true,nil)`, `send := channel.SendRequest`, `open := client.OpenChannel`,
			`s.Run("x")`, `s.Start("x")`, `s.Shell()`, `s.RequestPty()`, `s.Setenv("a","b")`, `client.NewSession()`, `s.RequestSubsystem("sftp")`,
		} {
			src := []byte("package example\nimport \"golang.org/x/crypto/ssh\"\nfunc attempt(){" + call + "}")
			allowed := i < 2 && path == "internal/sshfiles/reader.go"
			if (len(rules(t, checkGo(path, src), RuleArch)) == 0) != allowed {
				t.Errorf("%s %s", path, call)
			}
		}
	}
}
