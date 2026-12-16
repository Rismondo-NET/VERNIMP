package agent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/windows"
)

// The request code has its own outbound pipe, separate from the status pipe
// that the status command prints. SYSTEM owns it, remote clients are refused
// by the pipe mode, network logons are denied, and only interactive logons
// may read. Each connection is checked again: the client must be the
// installed tray, in an interactive session, with an interactive token.
const (
	requestPipeName = `\\.\pipe\vernimp-agent-request`
	requestPipeSDDL = "O:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GR;;;IU)"
	requestLimit    = 256
)

type requestMessage struct {
	Code    string    `json:"code,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
}

var errRequestClient = errors.New("request code client refused")

func startRequestPipe() (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(requestPipeName)
	if err != nil {
		return windows.InvalidHandle, err
	}
	sd, err := windows.SecurityDescriptorFromString(requestPipeSDDL)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return newStatusPipe(name, sd)
}

// withRequestPublisher serves the current code next to the work. As with
// status, a reserved name or a failing client never stops the service.
func withRequestPublisher(ctx context.Context, c clock.Clock, start func() (windows.Handle, error), allow func(windows.Handle) error,
	current func() (string, time.Time), work func(context.Context) error) error {
	return withPipePublisher(ctx, c, start, func(ctx context.Context, h windows.Handle) error {
		return runPipeInstances(ctx, c, h, requestPipeName, requestPipeSDDL, func(ctx context.Context, h windows.Handle) error {
			return serveRequestCode(ctx, h, allow, current)
		})
	}, work)
}

// serveRequestCode writes nothing to a refused client. The connection closes
// and the next instance waits for the tray.
func serveRequestCode(ctx context.Context, h windows.Handle, allow func(windows.Handle) error, current func() (string, time.Time)) error {
	if allow(h) != nil {
		return nil
	}
	code, expires := current()
	message := requestMessage{}
	if validRequestCode(code) {
		message = requestMessage{Code: code, Expires: expires.UTC()}
	}
	body, err := json.Marshal(message)
	if err != nil {
		return err
	}
	defer clear(body)
	return serveStatus(ctx, h, body)
}

var (
	pipeClientProcess = kernel32.NewProc("GetNamedPipeClientProcessId")
	pipeClientSession = kernel32.NewProc("GetNamedPipeClientSessionId")
)

type requestClient struct {
	pid, session, tokenSession  uint32
	image                       string
	user, logon                 string
	interactive, network, admin bool
}

// inspectRequestClient reads what Windows records about the client of a
// connected pipe instance. It never trusts anything the client sends.
func inspectRequestClient(h windows.Handle) (requestClient, error) {
	var client requestClient
	if ok, _, _ := pipeClientProcess.Call(uintptr(h), uintptr(unsafe.Pointer(&client.pid))); ok == 0 || client.pid == 0 {
		return client, errRequestClient
	}
	if ok, _, _ := pipeClientSession.Call(uintptr(h), uintptr(unsafe.Pointer(&client.session))); ok == 0 {
		return client, errRequestClient
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, client.pid)
	if err != nil {
		return client, errRequestClient
	}
	defer windows.CloseHandle(process)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(process, 0, &buf[0], &size); err != nil {
		return client, errRequestClient
	}
	client.image = windows.UTF16ToString(buf[:size])
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return client, errRequestClient
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return client, errRequestClient
	}
	client.user = user.User.Sid.String()
	var n uint32
	if err := windows.GetTokenInformation(token, windows.TokenSessionId, (*byte)(unsafe.Pointer(&client.tokenSession)),
		uint32(unsafe.Sizeof(client.tokenSession)), &n); err != nil {
		return client, errRequestClient
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return client, errRequestClient
	}
	client.inspectGroups(groups.AllGroups())
	client.admin = localAdministrator(token, groups.AllGroups())
	return client, nil
}

func (client *requestClient) inspectGroups(groups []windows.SIDAndAttributes) {
	for _, group := range groups {
		if group.Attributes&windows.SE_GROUP_ENABLED == 0 || group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 {
			continue
		}
		if group.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID {
			client.logon = group.Sid.String()
		}
		switch group.Sid.String() {
		case "S-1-5-4": // INTERACTIVE
			client.interactive = true
		case "S-1-5-2": // NETWORK
			client.network = true
		}
	}
}

// The tray normally runs without elevation. A deny-only group alone cannot
// authorize a selection. For a split token check the enabled group on its
// Windows-linked token. Never impersonate the user or run elevated code.
func localAdministrator(token windows.Token, groups []windows.SIDAndAttributes) bool {
	if enabledAdministratorsGroup(groups) {
		return true
	}
	linked, err := token.GetLinkedToken()
	if err != nil {
		return false
	}
	defer linked.Close()
	elevated, err := linked.GetTokenGroups()
	return err == nil && enabledAdministratorsGroup(elevated.AllGroups())
}

func enabledAdministratorsGroup(groups []windows.SIDAndAttributes) bool {
	for _, group := range groups {
		if group.Attributes&windows.SE_GROUP_ENABLED != 0 && group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 &&
			group.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return true
		}
	}
	return false
}

// allowed accepts only the installed tray of a person's interactive
// session. Services, scheduled tasks and network logons never qualify.
func (r requestClient) allowed(tray string) bool {
	switch r.user {
	case systemSID, "S-1-5-19", "S-1-5-20":
		return false
	}
	return r.pid != 0 && r.session != 0 && r.session == r.tokenSession && r.interactive && !r.network &&
		tray != "" && strings.EqualFold(filepath.Clean(r.image), filepath.Clean(tray))
}

// Authorization and the sign-in identity come from the same inspected process.
type trayAuthorization func(windows.Handle) (requestClient, error)

func allowRequestClient(tray string) trayAuthorization {
	return func(h windows.Handle) (requestClient, error) {
		client, err := inspectRequestClient(h)
		if err != nil || !client.allowed(tray) {
			return requestClient{}, errRequestClient
		}
		return client, nil
	}
}

// ReadRequestCode asks the service for the current request code. An older
// service has no request pipe: that is reported as no code, never as an error
// that blocks the browser link.
func ReadRequestCode(ctx context.Context, c clock.Clock) (string, time.Time) {
	name, err := windows.UTF16PtrFromString(requestPipeName)
	if err != nil {
		return "", time.Time{}
	}
	ctx, cancel := clock.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for {
		code, expires, err := readRequestCode(ctx, name, systemSID, c.Now())
		if err == nil {
			return code, expires
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || c.Sleep(ctx, 50*time.Millisecond) != nil {
			return "", time.Time{}
		}
	}
}

func readRequestCode(ctx context.Context, name *uint16, ownerSID string, now time.Time) (string, time.Time, error) {
	raw, err := readPipeMessage(ctx, name, ownerSID, requestLimit)
	if err != nil {
		return "", time.Time{}, err
	}
	defer clear(raw)
	var message requestMessage
	if json.Unmarshal(raw, &message) != nil {
		return "", time.Time{}, errors.New("invalid VERNIMP request code message")
	}
	if !validRequestCode(message.Code) || !now.Before(message.Expires) || message.Expires.Sub(now) > requestCodeLifetime {
		return "", time.Time{}, nil
	}
	return message.Code, message.Expires, nil
}
