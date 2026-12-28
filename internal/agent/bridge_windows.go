//go:build windows

package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	worker "github.com/Rismondo-NET/VERNIMP/worker/windows"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const bridgeEntry = "Binary-Worker.ps1"

var errUnsafeBridgeFolder = errors.New("unsafe system directory in Windows registry")

func bridgeStartFailure(err error) string {
	if errors.Is(err, errUnsafeBridgeFolder) {
		return "worker_bridge_start_failed: " + errUnsafeBridgeFolder.Error()
	}
	return "worker_bridge_start_failed"
}

func workerFiles(fn func(string, []byte) error) error {
	return fs.WalkDir(worker.Files, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := worker.Files.ReadFile(path)
		if err != nil {
			return err
		}
		return fn(path, data)
	})
}

func extractWorkerFiles(dir string) error {
	return workerFiles(func(name string, data []byte) error {
		return replaceFile(filepath.Join(dir, name), data)
	})
}

func verifyWorkerFiles(dir string) error {
	return workerFiles(func(name string, data []byte) error {
		file, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		defer file.Close()
		hash := sha256.New()
		n, err := io.Copy(hash, io.LimitReader(file, int64(len(data))+1))
		want := sha256.Sum256(data)
		if err != nil || n != int64(len(data)) || !bytes.Equal(hash.Sum(nil), want[:]) {
			return errors.New("embedded worker code failed integrity check")
		}
		return nil
	})
}

func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".agent-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	err = errors.Join(writeErr, tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

type bridge struct {
	cmd   *exec.Cmd
	job   windows.Handle
	code  string
	input io.WriteCloser
	reply <-chan Reply
	done  <-chan error
	// stopping is closed when the service stops. nil waits for every answer.
	stopping <-chan struct{}
}

// A service crash must release the PowerShell instance lock and must not
// leave a privileged operation process running after its service is gone.
func ownBridgeJob(pid int) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	if err == nil {
		var process windows.Handle
		process, err = windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
		if err == nil {
			defer windows.CloseHandle(process)
			err = windows.AssignProcessToJobObject(job, process)
		}
	}
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

var bridgeThreadProcessID = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessIdOfThread")

// os/exec closes CreateProcess's primary thread handle. A newly suspended
// child has one thread, which is tied back to the same process before resume.
func resumeBridgeThread(pid int) error {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	var threadID uint32
	for err = windows.Thread32First(snapshot, &entry); err == nil; err = windows.Thread32Next(snapshot, &entry) {
		if entry.OwnerProcessID != uint32(pid) {
			continue
		}
		if threadID != 0 {
			return errors.New("suspended bridge has more than one thread")
		}
		threadID = entry.ThreadID
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return err
	}
	if threadID == 0 {
		return errors.New("suspended bridge thread was not found")
	}
	thread, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME|windows.THREAD_QUERY_LIMITED_INFORMATION, false, threadID)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(thread)
	owner, _, _ := bridgeThreadProcessID.Call(uintptr(thread))
	if owner != uintptr(pid) {
		return errors.New("suspended bridge thread no longer belongs to the child")
	}
	count, err := windows.ResumeThread(thread)
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("bridge thread has an unexpected suspend count")
	}
	return nil
}

func startContainedBridge(cmd *exec.Cmd, assign func(int) (windows.Handle, error)) (_ windows.Handle, err error) {
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	var job windows.Handle
	defer func() {
		if err != nil {
			_ = cmd.Process.Kill() // this exact child was just created
			_ = cmd.Wait()
			if job != 0 {
				_ = windows.CloseHandle(job)
			}
		}
	}()
	job, err = assign(cmd.Process.Pid)
	if err != nil {
		return 0, err
	}
	if err := resumeBridgeThread(cmd.Process.Pid); err != nil {
		return 0, err
	}
	return job, nil
}

func newBridgeCommand(dir string) (*exec.Cmd, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	winDir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return nil, err
	}
	locations, err := bridgeLocationEnv(winDir)
	if err != nil {
		return nil, err
	}
	exe := filepath.Join(system, `WindowsPowerShell\v1.0\powershell.exe`)
	cmd := exec.Command(exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", filepath.Join(dir, bridgeEntry))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Dir = system
	// No inherited environment secrets or writable search paths reach the
	// SYSTEM operation process or its compiler.
	cmd.Env = []string{
		"SystemRoot=" + winDir,
		"windir=" + winDir,
		"COMSPEC=" + filepath.Join(system, "cmd.exe"),
		"PATH=" + strings.Join([]string{system, filepath.Dir(exe)}, ";"),
		// Without it PowerShell opens a program like a document: it does not
		// wait for it and sets no exit code.
		"PATHEXT=.COM;.EXE;.BAT;.CMD",
		"PSModulePath=" + filepath.Join(filepath.Dir(exe), "Modules"),
		"OS=Windows_NT",
		"TEMP=" + dir,
		"TMP=" + dir,
	}
	cmd.Env = append(cmd.Env, locations...)
	return cmd, nil
}

func bridgeLocationEnv(winDir string) ([]string, error) {
	// The shell's ProgramData lookup can expand %SystemDrive% using the
	// caller's environment. Read the machine's raw registry values and expand
	// only the Windows locations returned by the system API.
	const access = registry.QUERY_VALUE | registry.WOW64_64KEY
	const currentVersion = `SOFTWARE\Microsoft\Windows\CurrentVersion`
	profiles, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, access)
	if err != nil {
		return nil, err
	}
	defer profiles.Close()
	programs, err := registry.OpenKey(registry.LOCAL_MACHINE, currentVersion, access)
	if err != nil {
		return nil, err
	}
	defer programs.Close()
	return bridgeLocationValues(winDir, profiles.GetStringValue, programs.GetStringValue)
}

func bridgeLocationValues(winDir string, profileValue, programValue func(string) (string, uint32, error)) ([]string, error) {
	volume := filepath.VolumeName(winDir)
	env := []string{"SystemDrive=" + volume}
	for _, folder := range []struct {
		read           func(string) (string, uint32, error)
		value          string
		names          []string
		optional       bool
		checkDirectory bool
	}{
		{profileValue, "ProgramData", []string{"ProgramData", "ALLUSERSPROFILE"}, false, false},
		{programValue, "ProgramFilesDir", []string{"ProgramFiles"}, false, false},
		{programValue, "ProgramFilesDir (x86)", []string{"ProgramFiles(x86)"}, true, true},
		{programValue, "CommonFilesDir", []string{"CommonProgramFiles"}, true, false},
	} {
		path, _, err := folder.read(folder.value)
		if folder.optional && errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(path, "%") {
			variable, rest, closed := strings.Cut(path[1:], "%")
			if !closed {
				return nil, errUnsafeBridgeFolder
			}
			switch strings.ToLower(variable) {
			case "systemdrive":
				path = volume + rest
			case "systemroot", "windir":
				path = winDir + rest
			}
		}
		pathVolume := filepath.VolumeName(path)
		driveLetterVolume := len(pathVolume) == 2 && pathVolume[1] == ':' && strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", rune(pathVolume[0]))
		if !driveLetterVolume || !filepath.IsAbs(path) || strings.ContainsRune(path, '%') {
			return nil, errUnsafeBridgeFolder
		}
		if folder.checkDirectory {
			info, err := os.Stat(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if !info.IsDir() {
				continue
			}
		}
		for _, name := range folder.names {
			env = append(env, name+"="+filepath.Clean(path))
		}
	}
	return env, nil
}

func startBridge(dir string) (*bridge, error) {
	if err := verifyWorkerFiles(dir); err != nil {
		return nil, err
	}
	cmd, err := newBridgeCommand(dir)
	if err != nil {
		return nil, err
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		_ = in.Close()
		return nil, err
	}
	// A crash or policy refusal may cause PowerShell to print arbitrary text.
	// Only the typed reply is ever consumed. stderr is discarded.
	job, err := startContainedBridge(cmd, ownBridgeJob)
	if err != nil {
		_ = in.Close()
		_ = out.Close()
		return nil, err
	}
	replies := make(chan Reply, 1)
	done := make(chan error, 1)
	go func() {
		lines := bufio.NewScanner(out)
		// The longest reply carries the root of the host's tenant.
		lines.Buffer(make([]byte, 4096), 8192)
		for lines.Scan() {
			var reply Reply
			if !decodeBridgeReply(lines.Bytes(), &reply) {
				break
			}
			select {
			case replies <- reply:
			default:
				_ = in.Close()
			}
		}
		close(replies)
		_ = in.Close()
		_ = out.Close()
		done <- cmd.Wait()
	}()
	return &bridge{cmd: cmd, job: job, code: dir, input: in, reply: replies, done: done}, nil
}

const maxClockOffset = 10 * 366 * 24 * 60 * 60

func decodeBridgeReply(data []byte, reply *Reply) bool {
	if json.Unmarshal(data, reply) != nil {
		return false
	}
	// This is an optional status hint. A new phase in a later payload must
	// neither appear as arbitrary text nor discard the operation's reply.
	reply.LdapsInitialize = ldapsSetupPhase(reply.LdapsInitialize)
	if reply.Failure != "" || (reply.Status != 200 && reply.Status != 204) || requestStatusLabel(reply.RequestStatus) == "" {
		reply.RequestStatus = ""
	}
	// Shown and reported only. More than ten years fits no message.
	reply.ClockOffset = max(-maxClockOffset, min(reply.ClockOffset, maxClockOffset))
	reply.SuggestionsOff = reply.RequestDestinations == "auto"
	reply.RequestDestinations = destinationOffer(reply.RequestDestinations)
	if reply.RequestCode == "" || reply.Failure != "" || (reply.Status != 200 && reply.Status != 204) {
		reply.RequestDestinations, reply.SuggestionsOff = "", false
	}
	if reply.RequestDestinations == "" || !requesttrack.Digest(reply.RequestScope) {
		reply.RequestScope = ""
	}
	return validReply(*reply)
}

func validReply(reply Reply) bool {
	if reply.Status < 0 || reply.Status > 599 || reply.RetryAfter < 0 || reply.RetryAfter > 999999999 {
		return false
	}
	return len(reply.Hostname) <= 253 && len(reply.Server) <= 260 &&
		len(reply.Mode) <= 64 && len(reply.LegacyMode) <= 64 && len(reply.ConsoleURL) <= 512 &&
		len(reply.UpdatePolicy) <= 16 && (reply.UpdateAck == "" || updateIDPattern.MatchString(reply.UpdateAck)) &&
		(reply.Update == nil || reply.Update.valid()) && (reply.RequestCode == "" || validRequestCode(reply.RequestCode)) &&
		len(reply.AgentRoot) <= 4096 && slices.Contains([]string{"", "connection", "certificate", "clock"}, reply.RootFailure) &&
		(reply.LdapsInitialize == "" || ldapsSetupPhase(reply.LdapsInitialize) != "")
}

func (b *bridge) exchange(req Request, timeout time.Duration) (Reply, error) {
	if err := verifyWorkerFiles(b.code); err != nil {
		return Reply{}, err
	}
	if err := json.NewEncoder(b.input).Encode(req); err != nil {
		return Reply{}, errors.New("Windows operation process stopped")
	}
	var timedOut <-chan struct{}
	// Execute, settle and journal recovery can be inside an uninterruptible Windows
	// mutation. Let it return and flush its result before stopping or polling
	// again. The Go and PowerShell lease clocks still forbid a late new write.
	if req.Action != "execute" && req.Action != "settle" && req.Action != "init" {
		ctx, cancel := clock.WithTimeout(context.Background(), timeout)
		defer cancel()
		timedOut = ctx.Done()
	}
	// The server can hold a poll for seconds. Nothing has begun on this computer
	// then, and work that the answer may bring is read back later.
	var stopping <-chan struct{}
	if req.Action == "poll" {
		stopping = b.stopping
	}
	for {
		select {
		case reply, ok := <-b.reply:
			if !ok {
				return Reply{}, errors.New("Windows operation process returned no valid reply")
			}
			return reply, nil
		case <-stopping:
			stopping = nil
			ctx, cancel := clock.WithTimeout(context.Background(), min(time.Second, timeout))
			defer cancel()
			timedOut = ctx.Done()
		case <-timedOut:
			// Kill only the specific child we started. Task takeover reconciles
			// an uncertain scheduler action before it is attempted again.
			_ = b.cmd.Process.Kill()
			return Reply{}, errors.New("Windows operation process timed out")
		}
	}
}

func (b *bridge) close() error {
	defer windows.CloseHandle(b.job)
	_ = b.input.Close()
	ctx, cancel := clock.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	select {
	case err := <-b.done:
		return err
	case <-ctx.Done():
		_ = b.cmd.Process.Kill()
		return <-b.done
	}
}

// start is the interactive tray’s only process launch. It always starts the
// installed tray in the same user session, never the service or watchdog.
func (r *trayReload) start() error {
	p := r.paths
	if err := (windowsUpdater{paths: p}).checkProgram(); err != nil {
		return err
	}
	if err := checkPath(p.trayDir(), true, true, true, false); err != nil {
		return err
	}
	exe := p.trayExecutable()
	if err := checkPath(exe, false, false, true, false); err != nil {
		return err
	}
	if info := trayImageInfo(exe); info == nil || !os.SameFile(r.tried, info) {
		return errors.New("installed tray changed during restart")
	}
	cmd := p.trayCommand()
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}

// trayInstead is the installed tray, for a tray started from the program of
// the service beside it. The service tells only the installed tray what this
// Windows sign-in requested, so any other window would look empty.
// It is returned even if it is missing: starting it then says why, and no
// window that can't send takes the place of the installed one.
func (p agentPaths) trayInstead(exe string) *exec.Cmd {
	if !strings.EqualFold(filepath.Clean(exe), p.executable()) {
		return nil
	}
	return p.trayCommand()
}

func (p agentPaths) trayCommand() *exec.Cmd {
	// No shell, inherited credentials, or arguments from the status pipe.
	cmd := exec.Command(p.trayExecutable(), "tray")
	cmd.Dir = p.trayDir()
	// Suppress the console only. STARTF_USESHOWWINDOW with SW_HIDE would
	// also hide the first Status window the user asks to open.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Env = []string{}
	for _, key := range []string{"SystemDrive", "SystemRoot", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	return cmd
}
