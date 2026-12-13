package panos

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"mime/multipart"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func (*Adapter) Import(ctx context.Context, t adapters.Target, r adapters.Request, name string) error {
	expected, found, err := keypairName(ctx, t, r)
	if err != nil {
		return err
	}
	if !versionedName.MatchString(name) || name != expected {
		return remote.Errorf(remote.Terminal, "PAN-OS import name does not belong to this leaf")
	}
	if found != nil {
		return nil
	}
	scope, _ := commitScope(name, nil, false)
	if _, _, err := checkScope(ctx, t, scope); err != nil {
		return err
	}
	key, err := pki.ParsePKCS8(r.Key)
	if err != nil {
		return remote.Errorf(remote.Terminal, "invalid PAN-OS import key")
	}
	creds, err := credential(t)
	if err != nil {
		return err
	}
	passphrase := vault.NewSecret(creds.passphrase)
	defer passphrase.Zero()
	pfx, err := pki.EncodePFX(key, r.Bundle, passphrase)
	if err != nil {
		return remote.Errorf(remote.Terminal, "could not build the PAN-OS PKCS#12 bundle")
	}
	defer clear(pfx)
	err = uploadCertificate(ctx, t, name, "keypair", "pkcs12", pfx, creds.passphrase)
	if err != nil {
		if remote.KindOf(err) == remote.Terminal {
			return rejectedImport(ctx, t, r, name, err)
		}
		return err
	}
	if observed, err := checkedObject(ctx, t, r, name); err != nil || observed == nil {
		return remote.New(remote.Unknown, "PAN-OS did not confirm the imported keypair", err)
	}
	return nil
}

func rejectedImport(ctx context.Context, t adapters.Target, r adapters.Request, name string, rejected error) error {
	if observed, err := checkedObject(ctx, t, r, name); err != nil || observed != nil {
		return err
	}
	names, err := listNames(ctx, t, certificatesPath+"/entry")
	if err != nil {
		return err
	}
	for _, other := range names {
		cert, err := readCertificate(ctx, t, other, false, false)
		if err != nil {
			return err
		}
		if cert != nil && pki.Fingerprint(cert.certs[0]) == r.Fingerprint {
			return cause.With(remote.Errorf(remote.Conflict, "PAN-OS refused the named copy; read-back found the same leaf only under another name"), cause.PANOSDuplicateLeaf, nil)
		}
	}
	return rejected
}

func uploadCertificate(ctx context.Context, t adapters.Target, name, category, format string, payload, passphrase []byte) error {
	var headers bytes.Buffer
	writer := multipart.NewWriter(&headers)
	fields := [][2]string{{"type", "import"}, {"category", category}, {"certificate-name", name}, {"format", format}}
	for _, field := range fields {
		if err := writer.WriteField(field[0], field[1]); err != nil {
			return remote.Errorf(remote.Terminal, "could not prepare PAN-OS import")
		}
	}
	passOffset := headers.Len()
	if len(passphrase) != 0 {
		_, err := writer.CreateFormField("passphrase")
		if err != nil {
			return remote.Errorf(remote.Terminal, "could not prepare PAN-OS import passphrase")
		}
		passOffset = headers.Len()
	}
	_, err := writer.CreateFormFile("file", "certificate."+format)
	if err != nil {
		return remote.Errorf(remote.Terminal, "could not prepare PAN-OS PKCS#12 upload")
	}
	fileOffset := headers.Len()
	_ = writer.Close()
	var body bytes.Buffer
	body.Grow(headers.Len() + len(passphrase) + len(payload))
	defer func() { clear(body.Bytes()) }()
	fieldsBytes := headers.Bytes()
	body.Write(fieldsBytes[:passOffset])
	body.Write(passphrase)
	body.Write(fieldsBytes[passOffset:fileOffset])
	body.Write(payload)
	body.Write(fieldsBytes[fileOffset:])
	_, err = post(ctx, t, writer.FormDataContentType(), bytes.NewReader(body.Bytes()), true)
	return err
}

func (*Adapter) ChainPresent(ctx context.Context, t adapters.Target, r adapters.Request) (bool, error) {
	return ensureChain(ctx, t, r, false)
}

func (*Adapter) ImportChain(ctx context.Context, t adapters.Target, r adapters.Request) error {
	_, err := ensureChain(ctx, t, r, true)
	return err
}

func ensureChain(ctx context.Context, t adapters.Target, r adapters.Request, write bool) (bool, error) {
	leafName, cert, err := keypairName(ctx, t, r)
	if err != nil || cert == nil {
		return false, err
	}
	for _, intermediate := range r.Bundle.Chain {
		fp := pki.Fingerprint(intermediate)
		if slices.ContainsFunc(cert.certs[1:], func(c *x509.Certificate) bool { return pki.Fingerprint(c) == fp }) {
			continue
		}
		name := "vernimp-" + fp[:20]
		previous, err := readCertificate(ctx, t, name, false, false)
		if err != nil {
			return false, err
		}
		if previous != nil {
			if pki.Fingerprint(previous.certs[0]) != fp {
				return false, remote.Errorf(remote.Conflict, "PAN-OS versioned issuer name already holds a different certificate")
			}
			continue
		}
		if !write {
			return false, nil
		}
		scope, _ := commitScope(leafName, nil, false)
		scope.protected = append(scope.protected, certPath(name))
		if _, _, err := checkScope(ctx, t, scope); err != nil {
			return false, err
		}
		if err := uploadCertificate(ctx, t, name, "certificate", "pem", pki.EncodeCertificatesPEM(intermediate), nil); err != nil {
			return false, err
		}
		observed, err := readCertificate(ctx, t, name, false, false)
		if err != nil || observed == nil || pki.Fingerprint(observed.certs[0]) != fp {
			return false, remote.New(remote.Unknown, "PAN-OS did not confirm the imported issuer certificate", err)
		}
	}
	return true, nil
}

func (*Adapter) Bind(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) error {
	l, err := locate(b)
	if err != nil {
		return err
	}
	if err := checkProfileRole(ctx, t, b); err != nil {
		return err
	}
	if !namePattern.MatchString(c.From) || !namePattern.MatchString(c.To) ||
		(!versionedName.MatchString(c.From) && !versionedName.MatchString(c.To)) {
		return remote.Errorf(remote.Terminal, "PAN-OS selection requires an existing certificate and a versioned object")
	}
	current, err := readSelection(ctx, t, l, false)
	if err != nil {
		return err
	}
	from := slices.Index(current, c.From)
	if slices.Contains(current, c.To) && (from < 0 || c.From == c.To) {
		return nil
	}
	if from < 0 || slices.Contains(current, c.To) {
		return remote.Errorf(remote.Conflict, "PAN-OS selection changed or the binding disappeared")
	}
	running, err := readSelection(ctx, t, l, true)
	if err != nil {
		return err
	}
	want := slices.Clone(current)
	want[from] = c.To
	if !slices.Equal(running, current) && !slices.Equal(running, want) {
		return remote.Errorf(remote.Conflict, "PAN-OS has a different pending selection at this binding")
	}
	cert, err := readCertificate(ctx, t, c.To, false, true)
	if err != nil {
		return err
	}
	if cert == nil || (versionedName.MatchString(c.To) && !strings.HasPrefix(pki.Fingerprint(cert.certs[0]), strings.TrimPrefix(c.To, "vernimp-"))) {
		return remote.Errorf(remote.Conflict, "PAN-OS cannot select a missing or mismatched keypair")
	}
	element := "<certificate>" + c.To + "</certificate>"
	if l.list {
		var members strings.Builder
		members.WriteString("<certificates>")
		for _, member := range want {
			members.WriteString("<member>" + member + "</member>")
		}
		members.WriteString("</certificates>")
		element = members.String()
	}
	// Only locate can produce the entry and field. All embedded names passed
	// namePattern before they reached XML or XPath.
	_, err = form(ctx, t, url.Values{"type": {"config"}, "action": {"edit"}, "xpath": {l.entry + l.field}, "element": {element}}, true)
	return err
}

func (a *Adapter) Rollback(ctx context.Context, t adapters.Target, bindings []adapters.Binding, previous map[string]adapters.Change) error {
	for _, b := range bindings {
		if c, ok := previous[b.Key()]; ok {
			if err := a.Bind(ctx, t, b, c); err != nil {
				return err
			}
		}
	}
	return nil
}

const (
	jobsCommand  = "<show><jobs><all/></jobs></show>"
	locksCommand = "<show><commit-locks/></show>"
)

type job struct {
	ID     uint64 `xml:"id"`
	Type   string `xml:"type"`
	User   string `xml:"user"`
	Status string `xml:"status"`
	Result string `xml:"result"`
}

func jobs(ctx context.Context, t adapters.Target, cmd string) ([]job, error) {
	out, err := operation(ctx, t, cmd)
	if err != nil {
		return nil, err
	}
	var data struct {
		Jobs []job `xml:"job"`
	}
	if err := result(out, &data); err != nil {
		return nil, err
	}
	return data.Jobs, nil
}

func jobState(ctx context.Context, t adapters.Target, id uint64, admin string) (bool, error) {
	observed, err := jobs(ctx, t, "<show><jobs><id>"+strconv.FormatUint(id, 10)+"</id></jobs></show>")
	if err != nil {
		return false, err
	}
	if len(observed) != 1 || observed[0].ID != id || observed[0].User != admin || observed[0].Type != "Commit" {
		return false, remote.Errorf(remote.Unknown, "PAN-OS did not identify this administrator's commit job")
	}
	if observed[0].Status != "FIN" {
		return false, nil
	}
	if observed[0].Result != "OK" {
		detail := "Inspect the firewall job before authorizing another commit."
		err := remote.Errorf(remote.Conflict, "PAN-OS commit job %d failed. %s", id, detail)
		return false, cause.With(err, cause.PANOSCommitFailed, map[string]any{"commitJobId": id, "detail": detail})
	}
	return true, nil
}

func pendingCommit(ctx context.Context, t adapters.Target, admin string) (uint64, error) {
	out, err := operation(ctx, t, locksCommand)
	if err != nil {
		return 0, err
	}
	var data struct {
		Locks *struct {
			Entries []struct {
				Admin string `xml:"name,attr"`
			} `xml:"entry"`
		} `xml:"commit-locks"`
	}
	if err := result(out, &data); err != nil {
		return 0, err
	}
	if data.Locks != nil {
		for _, lock := range data.Locks.Entries {
			if lock.Admin != admin {
				return 0, cause.With(remote.Errorf(remote.RateLimited, "PAN-OS commit lock is held"), cause.PANOSCommitBusy, nil)
			}
		}
	}
	all, err := jobs(ctx, t, jobsCommand)
	if err != nil {
		return 0, err
	}
	var newest uint64
	for _, j := range all {
		if j.Type != "Commit" {
			continue
		}
		if j.Status != "FIN" {
			return 0, cause.With(remote.Errorf(remote.RateLimited, "PAN-OS commit job %d is still running", j.ID), cause.PANOSCommitBusy, nil)
		}
		newest = max(newest, j.ID)
	}
	return newest, nil
}

type evidence struct {
	HighJobID   uint64 `json:"high_job_id"`
	Fingerprint string `json:"fingerprint"`
	Journal     string `json:"journal,omitempty"`
}

func candidate(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) (location, string, error) {
	l, err := locate(b)
	if err != nil {
		return l, "", err
	}
	if err := checkProfileRole(ctx, t, b); err != nil {
		return l, "", err
	}
	selected, err := readSelection(ctx, t, l, false)
	if err != nil {
		return l, "", err
	}
	if !slices.Contains(selected, c.To) || (c.To != c.From && c.From != "" && slices.Contains(selected, c.From)) {
		return l, "", remote.Errorf(remote.Conflict, "PAN-OS candidate selection drifted before commit")
	}
	cert, err := readCertificate(ctx, t, c.To, false, true)
	if err != nil {
		return l, "", err
	}
	if cert == nil {
		return l, "", remote.Errorf(remote.Conflict, "PAN-OS candidate keypair disappeared")
	}
	return l, pki.Fingerprint(cert.certs[0]), nil
}

func (a *Adapter) CaptureApply(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) (json.RawMessage, error) {
	_, fp, err := candidate(ctx, t, b, c)
	if err != nil {
		return nil, err
	}
	creds, err := credential(t)
	if err != nil {
		return nil, err
	}
	last, err := pendingCommit(ctx, t, creds.admin)
	if err != nil {
		return nil, err
	}
	scope, err := a.takeScope(ctx, t, b, c)
	if err != nil {
		return nil, err
	}
	journal, pending, err := checkScope(ctx, t, scope)
	if err != nil {
		return nil, err
	}
	if !pending {
		return nil, remote.Errorf(remote.Conflict, "PAN-OS running state differs but there is no commit in scope")
	}
	return json.Marshal(evidence{HighJobID: last, Fingerprint: fp, Journal: journal})
}

func observedSelection(ctx context.Context, t adapters.Target, l location, c adapters.Change, fp string) (bool, error) {
	// A target-wide commit is only complete after all edits by this dedicated
	// administrator have left the candidate journal. An individual profile
	// may already match when its siblings have yet to take effect.
	if pending, err := ownsCandidate(ctx, t); err != nil || pending {
		return false, err
	}
	active, err := readSelection(ctx, t, l, true)
	if err != nil || !slices.Contains(active, c.To) || (c.From != c.To && c.From != "" && slices.Contains(active, c.From)) {
		return false, err
	}
	cert, err := readCertificate(ctx, t, c.To, true, true)
	return err == nil && cert != nil && pki.Fingerprint(cert.certs[0]) == fp, err
}

func (a *Adapter) Applied(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) (bool, error) {
	l, fp, err := candidate(ctx, t, b, c)
	if err != nil {
		return false, err
	}
	if len(c.ApplyEvidence) == 0 {
		return observedSelection(ctx, t, l, c, fp)
	}
	var prior evidence
	if json.Unmarshal(c.ApplyEvidence, &prior) != nil || prior.Fingerprint != fp {
		return false, remote.Errorf(remote.Conflict, "PAN-OS keypair no longer matches the recorded commit intent")
	}
	creds, err := credential(t)
	if err != nil {
		return false, err
	}
	all, err := jobs(ctx, t, jobsCommand)
	if err != nil {
		return false, err
	}
	var id uint64
	for _, j := range all {
		if j.ID > prior.HighJobID && j.Type == "Commit" && j.User == creds.admin {
			if id != 0 {
				return false, remote.Errorf(remote.Conflict, "multiple PAN-OS commit jobs could match the recorded intent")
			}
			id = j.ID
		}
	}
	if id != 0 {
		done, err := jobState(ctx, t, id, creds.admin)
		if err != nil {
			return false, err
		}
		if !done {
			return false, remote.Errorf(remote.Retryable, "PAN-OS commit job is still running")
		}
	}
	return observedSelection(ctx, t, l, c, fp)
}

func (a *Adapter) Apply(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) error {
	l, fp, err := candidate(ctx, t, b, c)
	if err != nil {
		return err
	}
	var prior evidence
	if json.Unmarshal(c.ApplyEvidence, &prior) != nil || prior.Fingerprint != fp {
		return remote.Errorf(remote.Conflict, "PAN-OS partial commit requires matching journal evidence")
	}
	creds, err := credential(t)
	if err != nil {
		return err
	}
	last, err := pendingCommit(ctx, t, creds.admin)
	if err != nil {
		return err
	}
	if done, err := observedSelection(ctx, t, l, c, fp); err != nil || done {
		return err
	}
	if pending, err := ownsCandidate(ctx, t); err != nil {
		return err
	} else if !pending {
		return remote.Errorf(remote.Conflict, "PAN-OS configuration has no candidate changes to commit")
	}
	if last != prior.HighJobID {
		return remote.Errorf(remote.Conflict, "PAN-OS job history changed after the commit intent was captured")
	}
	changes, err := candidateChanges(ctx, t)
	if err != nil {
		return err
	}
	if prior.Journal == "" || prior.Journal != journalDigest(changes) {
		return candidateScopeError("PAN-OS candidate journal changed after the commit intent was captured")
	}
	// There is deliberately no full, forced, cross-administrator or Panorama commit.
	cmd := "<commit><partial><admin><member>" + creds.admin + "</member></admin></partial></commit>"
	out, err := form(ctx, t, url.Values{"type": {"commit"}, "action": {"partial"}, "cmd": {cmd}}, true)
	if err != nil {
		return err
	}
	var resultData struct {
		ID uint64 `xml:"job"`
	}
	if err := result(out, &resultData); err != nil || resultData.ID <= prior.HighJobID {
		return remote.Errorf(remote.Unknown, "PAN-OS did not return a new commit job ID")
	}
	wait := 250 * time.Millisecond
	deadline := t.Now().Add(120 * time.Second)
	for {
		done, err := jobState(ctx, t, resultData.ID, creds.admin)
		if err != nil {
			return err
		}
		if done {
			active, err := observedSelection(ctx, t, l, c, fp)
			if err != nil {
				return err
			}
			if !active {
				return remote.Errorf(remote.Unknown, "PAN-OS running configuration does not show the committed keypair")
			}
			return nil
		}
		remaining := deadline.Sub(t.Now())
		if remaining <= 0 || t.Sleep(ctx, min(wait, remaining)) != nil {
			break
		}
		wait = min(5*time.Second, 2*wait)
	}
	return remote.Errorf(remote.Unknown, "PAN-OS commit job %d did not finish during polling", resultData.ID)
}
