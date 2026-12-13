package netscaler

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

type saveBody struct {
	All bool `json:"all"`
}

func allowedWrite(method, resource, action string, body any) bool {
	if method != http.MethodPost {
		return false
	}
	switch b := body.(type) {
	case fileRow:
		return resource == "systemfile" && action == "" && managedFile.MatchString(b.Name) &&
			b.Location == sslDir && b.Encoding == "BASE64" && b.Content != ""
	case saveBody:
		return resource == "nsconfig" && action == "save" && !b.All
	case certKey:
		if resource != "sslcertkey" || !resourceName.MatchString(b.Name) || b.FIPS != "" || b.HSM != "" {
			return false
		}
		switch action {
		case "":
			return managedCA.MatchString(b.Name) && managedFile.MatchString(b.Cert) && strings.HasSuffix(b.Cert, ".crt") && b.Format == "PEM" &&
				b.Key == "" && b.Link == "" && !b.NoDomainCheck
		case "update":
			return serverCertKey(b.Name) && resourceName.MatchString(b.Cert) && resourceName.MatchString(b.Key) &&
				b.Cert != b.Key && b.Link == "" && b.Format == "PEM" && b.NoDomainCheck
		case "link", "unlink":
			return b.Cert == "" && b.Key == "" && b.Format == "" && !b.NoDomainCheck &&
				(action == "link" && (serverCertKey(b.Name) || managedCA.MatchString(b.Name) && managedCA.MatchString(b.Link)) && resourceName.MatchString(b.Link) && b.Name != b.Link ||
					action == "unlink" && b.Link == "" && serverCertKey(b.Name))
		}
	}
	return false
}

func (c *client) write(ctx context.Context, resource, action string, b any) error {
	if !allowedWrite(http.MethodPost, resource, action, b) {
		return remote.Errorf(remote.Terminal, "the NITRO write is outside the certificate allowlist")
	}
	body, err := json.Marshal(map[string]any{resource: b})
	if err != nil {
		return remote.Errorf(remote.Terminal, "could not encode the NITRO write")
	}
	defer clear(body)
	query := ""
	if action != "" {
		query = "action=" + action
	}
	_, err = c.request(ctx, http.MethodPost, resource, query, body, nil)
	return err
}

func (c *client) putFile(ctx context.Context, name string, content []byte) error {
	data, found, err := c.file(ctx, name)
	if err != nil {
		return err
	}
	if !found {
		writeErr := c.write(ctx, "systemfile", "", fileRow{Name: name, Location: sslDir, Encoding: "BASE64", Content: base64.StdEncoding.EncodeToString(content)})
		if writeErr != nil && remote.KindOf(writeErr) != remote.Unknown {
			return writeErr
		}
		data, found, err = c.file(ctx, name)
		if err != nil || !found {
			return remote.Errorf(remote.Unknown, "NetScaler did not confirm the uploaded file")
		}
	}
	defer clear(data)
	if !bytes.Equal(data, content) {
		return remote.Errorf(remote.Conflict, "the versioned NetScaler file has different content")
	}
	return nil
}

func (a *Adapter) Import(ctx context.Context, t adapters.Target, r adapters.Request, name string) error {
	expected, err := a.Stage(ctx, t, r)
	if err != nil {
		return err
	}
	if name != expected {
		return remote.Errorf(remote.Terminal, "the NetScaler version differs from the planned version")
	}
	key, err := pki.ParsePKCS8(r.Key)
	if err != nil || pki.KeyMatchesCertificate(key, r.Bundle.Leaf) != nil {
		return remote.Errorf(remote.Terminal, "the NetScaler private key does not match the leaf")
	}
	c, err := connect(t)
	if err != nil {
		return err
	}
	stem := fileStem(name)
	if err := c.putFile(ctx, stem+".crt", pki.EncodeCertificatesPEM(r.Bundle.Leaf)); err != nil {
		return err
	}
	return c.putFile(ctx, stem+".key", r.Key.Reveal())
}

func (c *client) hasCA(ctx context.Context, ca *x509.Certificate) (certKey, bool, error) {
	name := caName(ca)
	rows, err := c.certkeys(ctx, name)
	if err != nil || len(rows) == 0 {
		return certKey{}, false, err
	}
	row := rows[0]
	if row.Key != "" || row.Format != "PEM" || row.FIPS != "" || row.HSM != "" || sslFile(row.Cert) != fileStem(name)+".crt" {
		return row, false, remote.Errorf(remote.Conflict, "an existing NetScaler CA object has unexpected file references")
	}
	leaf, found, err := c.leaf(ctx, sslFile(row.Cert))
	if err != nil {
		return row, false, err
	}
	if !found {
		return row, false, nil
	}
	if !bytes.Equal(leaf.Raw, ca.Raw) {
		return row, false, remote.Errorf(remote.Conflict, "an existing NetScaler CA object has different content")
	}
	return row, true, nil
}

func (c *client) hasChain(ctx context.Context, chain []*x509.Certificate) (bool, error) {
	for i, ca := range chain {
		row, found, err := c.hasCA(ctx, ca)
		if err != nil || !found {
			return false, err
		}
		expected := ""
		if i+1 < len(chain) {
			expected = caName(chain[i+1])
		}
		if row.Link != expected {
			if row.Link == "" {
				return false, nil
			}
			return false, remote.Errorf(remote.Conflict, "a NetScaler CA object links to a different issuer")
		}
	}
	return true, nil
}

func (a *Adapter) ChainPresent(ctx context.Context, t adapters.Target, r adapters.Request) (bool, error) {
	chain := caChain(r.Bundle)
	if len(chain) == 0 {
		return true, nil
	}
	name, err := a.Stage(ctx, t, r)
	if err != nil {
		return false, err
	}
	c, err := connect(t)
	if err != nil {
		return false, err
	}
	raw, found, err := c.file(ctx, fileStem(name)+".chain")
	if err != nil || !found {
		return false, err
	}
	if !bytes.Equal(raw, pki.EncodeCertificatesPEM(chain...)) {
		return false, remote.Errorf(remote.Conflict, "the NetScaler staged chain differs from the planned chain")
	}
	return c.hasChain(ctx, chain)
}

func (a *Adapter) ImportChain(ctx context.Context, t adapters.Target, r adapters.Request) error {
	chain := caChain(r.Bundle)
	if len(chain) == 0 {
		return nil
	}
	name, err := a.Stage(ctx, t, r)
	if err != nil {
		return err
	}
	for i, ca := range chain {
		signed := r.Bundle.Leaf
		if i > 0 {
			signed = chain[i-1]
		}
		if signed.CheckSignatureFrom(ca) != nil {
			return remote.Errorf(remote.Terminal, "the NetScaler chain is not in issuer order")
		}
	}
	c, err := connect(t)
	if err != nil {
		return err
	}
	issuer := ""
	for i := len(chain) - 1; i >= 0; i-- {
		ca := chain[i]
		row, found, err := c.hasCA(ctx, ca)
		if err != nil {
			return err
		}
		if !found {
			file, caID := fileStem(caName(ca))+".crt", caName(ca)
			if err := c.putFile(ctx, file, pki.EncodeCertificatesPEM(ca)); err != nil {
				return err
			}
			if row.Name == "" {
				if err := c.write(ctx, "sslcertkey", "", certKey{Name: caID, Cert: file, Format: "PEM"}); err != nil {
					return err
				}
			}
			row, found, err = c.hasCA(ctx, ca)
			if err != nil {
				return err
			}
			if !found {
				return remote.Errorf(remote.Unknown, "the NetScaler CA could not be read after import")
			}
		}
		if row.Link != issuer {
			if row.Link != "" {
				return remote.Errorf(remote.Conflict, "a NetScaler CA object links to a different issuer")
			}
			if err := c.write(ctx, "sslcertkey", "link", certKey{Name: row.Name, Link: issuer}); err != nil {
				return err
			}
		}
		issuer = row.Name
	}
	return c.putFile(ctx, fileStem(name)+".chain", pki.EncodeCertificatesPEM(chain...))
}

func (a *Adapter) Bind(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) error {
	return a.selectFiles(ctx, t, b, change, false)
}

func (a *Adapter) selectFiles(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change, restoring bool) error {
	if err := a.CheckBinding(b); err != nil {
		return err
	}
	c, err := connect(t)
	if err != nil {
		return err
	}
	name := b.Params[ParamName]
	current, leaf, err := c.selected(ctx, name)
	if err != nil {
		return err
	}
	if leaf == nil {
		return remote.Errorf(remote.Conflict, "the NetScaler certkey disappeared")
	}
	refs, err := c.references(ctx, name)
	if err != nil {
		return err
	}
	decode := func(token string) (plannedSelection, error) {
		if objectName.MatchString(token) {
			s, err := c.requireDesired(ctx, token)
			return plannedSelection{selection: s}, err
		}
		return priorSelection(token)
	}
	destSelection, err := decode(change.To)
	if err != nil {
		return err
	}
	prior, err := decode(change.From)
	if err != nil {
		return err
	}
	if !restoring {
		if err := refs.checkForward(); err != nil {
			return err
		}
		digest := prior.ReferenceDigest
		if digest == "" || refs.digest != digest {
			return cause.With(remote.Errorf(remote.Conflict, "the NetScaler certkey references changed. Refresh the preview and obtain a new approval"),
				cause.NetScalerReferencesChanged, map[string]any{"certkey": name})
		}
	}
	want, previous := destSelection.selection, prior.selection
	if current == want {
		return nil
	}
	if change.FromFingerprint != "" && previous.Fingerprint != change.FromFingerprint {
		return remote.Errorf(remote.Conflict, "the NetScaler previous fingerprint changed")
	}
	samePair := current.Cert == want.Cert && current.Key == want.Key && current.Fingerprint == want.Fingerprint
	if current != previous && (!samePair || current.Link != previous.Link && current.Link != "") {
		return remote.Errorf(remote.Conflict, "the NetScaler certkey changed outside this delivery")
	}
	if !samePair {
		dest, found, err := c.leaf(ctx, want.Cert)
		if err != nil {
			return err
		}
		if !found || pki.Fingerprint(dest) != want.Fingerprint || !t.Now().Before(dest.NotAfter) {
			return remote.Errorf(remote.Conflict, "the NetScaler replacement or rollback file is missing, expired or changed")
		}
		if err := c.write(ctx, "sslcertkey", "update", certKey{Name: name, Cert: want.Cert, Key: want.Key, Format: "PEM", NoDomainCheck: true}); err != nil {
			return err
		}
		current, leaf, err = c.selected(ctx, name)
		if err != nil || leaf == nil || current.Cert != want.Cert || current.Key != want.Key || current.Fingerprint != want.Fingerprint {
			return remote.Errorf(remote.Unknown, "the NetScaler certkey update could not be read back")
		}
	}
	if current.Link != want.Link {
		if current.Link != "" {
			if current.Link != previous.Link {
				return remote.Errorf(remote.Conflict, "the NetScaler certkey issuer changed outside this delivery")
			}
			if err := c.write(ctx, "sslcertkey", "unlink", certKey{Name: name}); err != nil {
				return err
			}
		}
		if want.Link != "" {
			if err := c.write(ctx, "sslcertkey", "link", certKey{Name: name, Link: want.Link}); err != nil {
				return err
			}
		}
	}
	current, _, err = c.selected(ctx, name)
	if err != nil || current != want {
		return remote.Errorf(remote.Unknown, "the NetScaler certkey selection could not be confirmed")
	}
	return nil
}

func (a *Adapter) Rollback(ctx context.Context, t adapters.Target, bindings []adapters.Binding, previous map[string]adapters.Change) error {
	for _, b := range bindings {
		if change, ok := previous[b.Key()]; ok {
			if err := a.selectFiles(ctx, t, b, change, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *Adapter) Applied(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) (bool, error) {
	c, err := a.forSave(ctx, t, b, change, nil)
	if err != nil {
		return false, err
	}
	// Give the rollback its own apply-journal evidence even if an operator
	// saved the restored configuration before the job reached this step.
	if !objectName.MatchString(change.To) && len(change.ApplyEvidence) == 0 {
		return false, nil
	}
	return c.saved(ctx)
}

func (c *client) saved(ctx context.Context) (bool, error) {
	var res struct {
		Config nitroRows[struct {
			Changed *bool `json:"configchanged"`
		}] `json:"nsconfig"`
	}
	_, err := c.request(ctx, http.MethodGet, "nsconfig", "", nil, &res)
	if err != nil {
		return false, err
	}
	return len(res.Config) == 1 && res.Config[0].Changed != nil && !*res.Config[0].Changed, nil
}

func (a *Adapter) Apply(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) error {
	c, err := a.forSave(ctx, t, b, change, nil)
	if err != nil {
		return err
	}
	if !objectName.MatchString(change.To) && len(change.ApplyEvidence) != 0 {
		saved, err := c.saved(ctx)
		if err != nil || saved {
			return err
		}
	}
	return c.write(ctx, "nsconfig", "save", saveBody{})
}

func (a *Adapter) forSave(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change, refsByBinding map[string]referenceSet) (*client, error) {
	name := change.To
	if !objectName.MatchString(name) {
		name = ""
	}
	state, err := a.readBack(ctx, t, name, []adapters.Binding{b}, refsByBinding)
	if err != nil {
		return nil, err
	}
	if !state.Selects(b.Key(), change.To) {
		return nil, remote.Errorf(remote.Conflict, "the NetScaler selection changed before saving configuration")
	}
	return connect(t)
}
