package updates

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const Directory = "/etc/vernimp/update"
const Inbox = "inbox"
const RequestFile = "request.json"
const StatusFile = "status.json"
const HoldFile = "hold"
const MaxRequest = 4096

// Runtime is a directory on tmpfs (/dev/shm is one on every supported host, in
// an unprivileged container too, and stays writable under ProtectSystem=strict
// without any unit directive). The installer pre-creates it through a
// tmpfiles.d entry, owned by the service account with mode 0700, so no other
// local user can take the name first; the daemon and the helper units use it. It carries the two
// things that must never rest on persistent storage: the GitHub read token on
// its way to root, and the helper's result file. EnsureRuntime refuses a
// directory that is not on tmpfs or not the service account's own.
const Runtime = "/dev/shm/vernimp-update"
const TokenFile = "token"
const HelperResultFile = "helper-result.json"

const (
	Ready      = "Ready to check"
	Current    = "Up to date"
	Available  = "Update available"
	Preparing  = "Preparing"
	Prepared   = "Ready to install"
	Installing = "Installing"
	Complete   = "Update complete"
	Failed     = "Update failed"
	Recovery   = "Recovery required"
)

var idRE = regexp.MustCompile(`^update_[a-z0-9]{1,64}$`)

type Request struct {
	ID        string `json:"id"`
	Action    string `json:"action"`
	Version   string `json:"version"`
	ReleaseID int64  `json:"releaseId"`
	// PublicSource asks for PublicRepository in place of the repository of the
	// root-owned configuration. It is the only other source root accepts.
	PublicSource bool         `json:"publicSource,omitempty"`
	Token        vault.Secret `json:"-"`
	// HasToken says that the sender also placed the read token in the runtime
	// directory. The request file itself never contains it.
	HasToken bool `json:"-"`
}

type wireRequest struct {
	Request
	TokenFile bool `json:"tokenFile"`
}

const TenantConversion = "tenant-conversion"

var conversionID = regexp.MustCompile(`^update_[0-9a-f]{32}$`)

func ValidConversionID(id string) bool { return conversionID.MatchString(id) }

func (r Request) valid() bool {
	if r.Action == TenantConversion {
		return ValidConversionID(r.ID) && ValidVersion(r.Version) && r.ReleaseID == 0 && !r.PublicSource && !r.HasToken && r.Token.IsZero()
	}
	return idRE.MatchString(r.ID) && ValidVersion(r.Version) && r.ReleaseID > 0 &&
		(r.Action == "prepare" || r.Action == "install" || r.Action == "cancel") &&
		ValidToken(r.Token) && (r.Action == "prepare" || r.Token.IsZero() && !r.HasToken)
}

// ParseRequest accepts only the exact canonical format emitted by Queue. This
// refuses duplicate/unknown fields, null, case aliases, and trailing values.
func ParseRequest(data []byte) (Request, error) {
	bad := errors.New("invalid update request")
	if len(data) > MaxRequest {
		return Request{}, bad
	}
	var w wireRequest
	if json.Unmarshal(data, &w) != nil {
		return Request{}, bad
	}
	canonical, err := json.Marshal(w)
	if err != nil {
		return Request{}, bad
	}
	defer clear(canonical)
	w.HasToken = w.TokenFile
	if !bytes.Equal(data, canonical) || !w.Request.valid() {
		return Request{}, bad
	}
	return w.Request, nil
}

// Queue publishes one request without replacing one that is waiting. The
// directory is service-writable; the updater never treats this as approval. The
// read token (prepare only) is written first, to tokenDir, a tmpfs directory
// owned by the service account; the request only says that it is there.
func Queue(dir, tokenDir string, r Request) error {
	if !r.valid() {
		return errors.New("invalid update request")
	}
	carries := r.Action == "prepare" && !r.Token.IsZero()
	if carries && tokenDir == "" {
		return errors.New("no runtime directory for the update token")
	}
	tokenPath := filepath.Join(tokenDir, TokenFile)
	if carries {
		// A waiting request owns the token file: refuse before touching it.
		if _, err := os.Lstat(filepath.Join(dir, RequestFile)); err == nil {
			return errors.New("an update request is already waiting")
		}
		if err := writeSecretFile(tokenDir, tokenPath, r.Token.Reveal()); err != nil {
			return err
		}
	}
	r.HasToken = carries
	data, err := json.Marshal(wireRequest{Request: r, TokenFile: carries})
	if err == nil {
		err = publish(dir, data)
	}
	clear(data)
	if err != nil && carries {
		_ = os.Remove(tokenPath)
	}
	return err
}

func publish(dir string, data []byte) error {
	f, err := os.CreateTemp(dir, ".request-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	// Publish without replacing a waiting request or leaving a second link.
	return publishRequest(f.Name(), filepath.Join(dir, RequestFile))
}

// writeSecretFile replaces name with data through a temporary file of mode 0600
// in the same directory, so a reader never sees a partial token.
func writeSecretFile(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, ".token-")
	if err != nil {
		return errors.New("could not place the update token in the runtime directory")
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return errors.New("could not place the update token in the runtime directory")
	}
	if err := os.Rename(f.Name(), name); err != nil {
		return errors.New("could not place the update token in the runtime directory")
	}
	return nil
}

type Status struct {
	RequestID string     `json:"requestId,omitempty"`
	State     string     `json:"state"`
	Installed string     `json:"installedVersion"`
	Candidate *Candidate `json:"candidate,omitempty"`
	Cause     string     `json:"causeCode,omitempty"`
	ChangedAt time.Time  `json:"changedAt,omitzero"`
}

// CanConvert admits only idle maintenance. After installation the updater
// keeps the installed candidate as evidence of the completed request. A failed
// update is idle too: the updater reports it only after the previous release
// runs again, and the report stays until the next request.
func (s Status) CanConvert(version string) bool {
	if s.Installed != version {
		return false
	}
	if s.State == Failed {
		return true
	}
	if s.Cause != "" {
		return false
	}
	switch s.State {
	case Ready, Current, Available:
		return s.Candidate == nil
	case Complete:
		return s.Candidate != nil && s.Candidate.Version == version && idRE.MatchString(s.RequestID)
	}
	return false
}

// Causes the root updater writes besides the ones in internal/cause.
const (
	// ForwardRetrying: the new version has committed (or may have), a later step
	// keeps failing and the hold stays. The updater keeps retrying that step.
	ForwardRetrying = "update_forward_retrying"
	// SwitchFailed: the release link or unit refresh failed before the candidate
	// ever started; the previous release was started again without any restore.
	SwitchFailed = "update_switch_failed"
	// RecoveryResolved: an operator ended Recovery required with `recover`.
	RecoveryResolved = "update_recovery_resolved"
	// RecoveryAborted: an operator ended Recovery required with `recover abort`:
	// the new release had never run, and the previous release was started again
	// on the untouched database.
	RecoveryAborted = "update_recovery_aborted"
)

// ForwardRetryingNow reports whether the root status says that a forward step is
// failing and being retried. Root wrote the file; the service only reads it.
func ForwardRetryingNow(dir string) bool {
	if dir == "" {
		return false
	}
	s, err := ReadStatus(dir)
	return err == nil && s.State == Installing && s.Cause == ForwardRetrying
}

// HoldStuckNow reports whether the hold marker has outlived HoldAlertAfter. The
// alert that says so is a notification, and a notification that cannot be sent
// while the hold lasts would never reach anyone: the one case where the hold
// itself is the reason to tell the operator.
func HoldStuckNow(dir string, now time.Time) bool {
	if dir == "" {
		return false
	}
	st, err := os.Lstat(filepath.Join(dir, HoldFile))
	return err == nil && now.Sub(st.ModTime()) > HoldAlertAfter
}

func ReadStatus(dir string) (Status, error) {
	s, _, err := ReadStatusWithReport(dir)
	return s, err
}

// UpdaterReport describes the executable that wrote the status, which may no
// longer be installed. It is not part of the public Status response.
type UpdaterReport struct {
	Executable   string   `json:"executableSha256"`
	Capabilities []string `json:"capabilities"`
}

// ReadStatusWithReport reads both fields from one bounded snapshot. A missing
// or malformed optional report is unknown, not a failure of status recovery.
// Callers still have to establish file provenance and check the installed binary.
func ReadStatusWithReport(dir string) (Status, *UpdaterReport, error) {
	var s statusRecord
	f, err := os.Open(filepath.Join(dir, StatusFile))
	if err != nil {
		return Status{}, nil, err
	}
	defer f.Close()
	const limit = MaxRequest + SignatureLimit
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit || json.Unmarshal(b, &s) != nil {
		return Status{}, nil, errors.New("invalid updater status")
	}
	if s.Candidate != nil {
		s.Candidate.Proof = s.PublisherProof
	}
	var report UpdaterReport
	if len(s.Updater) == 0 || json.Unmarshal(s.Updater, &report) != nil || !reportDigest.MatchString(report.Executable) || report.Capabilities == nil {
		return s.Status, nil, nil
	}
	return s.Status, &report, nil
}

var reportDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

type statusRecord struct {
	Status
	Updater        json.RawMessage `json:"updater,omitempty"`
	PublisherProof *Signature      `json:"publisherSignature,omitempty"`
}

func MarshalStatus(s Status, proof *Signature) ([]byte, error) {
	return json.Marshal(statusRecord{Status: s, PublisherProof: proof})
}

// Hold is a root-owned marker. An unexpected read error is not an all-clear.
func Hold(dir string) (bool, error) {
	if dir == "" {
		return false, nil
	}
	st, err := os.Lstat(filepath.Join(dir, HoldFile))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	return true, checkMarker(st)
}

func checkMarker(st os.FileInfo) error {
	if !st.Mode().IsRegular() || st.Size() != 0 || st.Mode().Perm()&0o022 != 0 {
		return errors.New("invalid update hold marker")
	}
	return nil
}
