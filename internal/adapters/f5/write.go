package f5

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const configPath = "/mgmt/tm/sys/config"
const cryptoCert = "/mgmt/tm/sys/crypto/cert"
const cryptoKey = "/mgmt/tm/sys/crypto/key"

type profilePatch struct {
	Pairs []pair `json:"certKeyChain"`
}
type installBody struct {
	Command   string `json:"command"`
	Name      string `json:"name"`
	Partition string `json:"partition"`
	Source    string `json:"from-local-file"`
}
type saveOption struct {
	Partitions string `json:"partitions"`
}
type saveBody struct {
	Command string       `json:"command"`
	Options []saveOption `json:"options"`
}
type uploadBody []byte

func allowedWrite(method, path, partition string, body any) bool {
	if !component.MatchString(partition) {
		return false
	}
	switch b := body.(type) {
	case profilePatch:
		name, ok := strings.CutPrefix(path, profilePath(partition, ""))
		return method == http.MethodPatch && ok && component.MatchString(name) &&
			(&Adapter{}).CheckBinding(adapters.Binding{Kind: KindClientSSL, Params: map[string]string{ParamProfile: ref(partition, name)}}) == nil &&
			len(b.Pairs) == 1 && b.Pairs[0].valid(partition)
	case installBody:
		source, ok := strings.CutPrefix(b.Source, uploadDir)
		if method != http.MethodPost || !ok || !uploadName.MatchString(source) || !managedFile.MatchString(b.Name) ||
			b.Partition != partition || b.Command != "install" {
			return false
		}
		switch {
		case strings.HasSuffix(b.Name, ".key"):
			return path == cryptoKey && strings.HasSuffix(source, ".key")
		case strings.HasSuffix(b.Name, ".chain.crt"):
			return path == cryptoCert && strings.HasSuffix(source, ".chain.crt")
		default:
			return path == cryptoCert && strings.HasSuffix(source, ".crt")
		}
	case saveBody:
		return method == http.MethodPost && path == configPath && b.Command == "save" &&
			len(b.Options) == 1 && b.Options[0].Partitions == "{ "+partition+" }"
	case uploadBody:
		name, ok := strings.CutPrefix(path, uploadRoot)
		return method == http.MethodPost && ok && uploadName.MatchString(name) && len(b) > 0 && len(b) <= maxUpload
	}
	return false
}

func (c *client) write(ctx context.Context, method, path string, body any) error {
	if !allowedWrite(method, path, c.partition, body) {
		return remote.Errorf(remote.Terminal, "the BIG-IP write is outside the certificate allowlist")
	}
	var raw []byte
	var uploadRange string
	if file, ok := body.(uploadBody); ok {
		raw = file
		uploadRange = completeRange(len(file))
	} else {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			return remote.Errorf(remote.Terminal, "could not encode the BIG-IP write")
		}
		defer clear(raw)
	}
	reply, _, err := c.request(ctx, method, path, nil, raw, uploadRange)
	defer clear(reply)
	if err != nil {
		return err
	}
	var status struct {
		Code int `json:"code"`
	}
	if len(reply) != 0 && json.Unmarshal(reply, &status) != nil {
		return remote.Errorf(remote.Unknown, "BIG-IP returned an invalid write response")
	}
	if status.Code >= 400 {
		return remote.FromStatus(status.Code, "", c.target.Now(), c.origin.Host, "BIG-IP iControl REST", true)
	}
	return nil
}

// TMOS uses the SHA1:size:digest form for legacy file checksums. The leaf is
// separately checked using SHA-256 of DER.
func sameChecksum(reported string, raw []byte) bool {
	hash := sha256.Sum256(raw)
	if reported == "SHA256:"+strconv.Itoa(len(raw))+":"+hex.EncodeToString(hash[:]) {
		return true
	}
	old := sha1.Sum(raw)
	return reported == "SHA1:"+strconv.Itoa(len(raw))+":"+hex.EncodeToString(old[:])
}

func completeRange(length int) string { return fmt.Sprintf("0-%d/%d", length-1, length) }

func (c *client) install(ctx context.Context, root, command, name, suffix string, raw []byte, expectedFP string) error {
	value := ref(c.partition, name)
	matches := func(f fileInfo) bool {
		return sameChecksum(f.Checksum, raw) && (expectedFP == "" || expectedFP == f.Fingerprint)
	}
	check := func() (bool, error) {
		obj, found, err := c.file(ctx, root, value)
		if err != nil || !found {
			return false, err
		}
		if !matches(obj) {
			return false, remote.Errorf(remote.Conflict, "a versioned BIG-IP object already has different content")
		}
		return true, nil
	}
	if found, err := check(); err != nil || found {
		return err
	}

	digest := sha256.Sum256([]byte(value))
	upload := "vn-upload-" + hex.EncodeToString(digest[:]) + suffix
	path := uploadRoot + upload
	// An upload can be repeated under its VERNIMP-owned staging name.
	if err := c.write(ctx, http.MethodPost, path, uploadBody(raw)); err != nil {
		return err
	}
	if found, err := check(); err != nil || found {
		return err
	}
	if err := c.write(ctx, http.MethodPost, command, installBody{Command: "install", Name: name, Partition: c.partition, Source: uploadDir + upload}); err != nil {
		return err
	}
	if found, err := check(); err != nil || !found {
		return remote.Errorf(remote.Unknown, "BIG-IP did not confirm the installed object")
	}
	return nil
}

func (a *Adapter) Import(ctx context.Context, t adapters.Target, r adapters.Request, name string) error {
	expected, err := a.Stage(ctx, t, r)
	if err != nil {
		return err
	}
	if name != expected {
		return remote.Errorf(remote.Terminal, "the BIG-IP object name differs from the planned version")
	}
	key, err := pki.ParsePKCS8(r.Key)
	if err != nil || pki.KeyMatchesCertificate(key, r.Bundle.Leaf) != nil {
		return remote.Errorf(remote.Terminal, "the BIG-IP private key does not match the leaf")
	}
	c, err := connect(t)
	if err != nil {
		return err
	}
	if err := c.install(ctx, certRoot, cryptoCert, name+".crt", ".crt", pki.EncodeCertificatesPEM(r.Bundle.Leaf), r.Fingerprint); err != nil {
		return err
	}
	return c.install(ctx, keyRoot, cryptoKey, name+".key", ".key", r.Key.Reveal(), "")
}

func (a *Adapter) ChainPresent(ctx context.Context, t adapters.Target, r adapters.Request) (bool, error) {
	if len(r.Bundle.Chain) == 0 {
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
	file, found, err := c.file(ctx, certRoot, ref(c.partition, name+".chain.crt"))
	if err != nil || !found {
		return false, err
	}
	if !sameChecksum(file.Checksum, pki.EncodeCertificatesPEM(r.Bundle.Chain...)) {
		return false, remote.Errorf(remote.Conflict, "the BIG-IP chain bundle differs from the planned chain")
	}
	return true, nil
}

func (a *Adapter) ImportChain(ctx context.Context, t adapters.Target, r adapters.Request) error {
	if len(r.Bundle.Chain) == 0 {
		return nil
	}
	name, err := a.Stage(ctx, t, r)
	if err != nil {
		return err
	}
	c, err := connect(t)
	if err != nil {
		return err
	}
	return c.install(ctx, certRoot, cryptoCert, name+".chain.crt", ".chain.crt", pki.EncodeCertificatesPEM(r.Bundle.Chain...), "")
}

func (a *Adapter) Bind(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) error {
	return a.selectPair(ctx, t, b, change)
}

func (a *Adapter) selectPair(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) error {
	if err := a.CheckBinding(b); err != nil {
		return err
	}
	c, err := connect(t)
	if err != nil {
		return err
	}
	value := b.Params[ParamProfile]
	current, _, found, err := c.selected(ctx, value)
	if err != nil {
		return err
	}
	if !found {
		return remote.Errorf(remote.Conflict, "the BIG-IP profile disappeared")
	}
	decode := func(token string) (selection, error) {
		if objectName.MatchString(token) {
			return selection{Pair: desiredPair(c.partition, token, current.Pair), Fingerprint: token[3:67]}, nil
		}
		return priorSelection(token, c.partition)
	}
	want, err := decode(change.To)
	if err != nil || current == want {
		return err
	}
	previous, err := decode(change.From)
	if err != nil {
		return err
	}
	if current != previous || change.FromFingerprint != "" && current.Fingerprint != change.FromFingerprint {
		return remote.Errorf(remote.Conflict, "the BIG-IP certKeyChain changed after preview")
	}
	cert, found, err := c.file(ctx, certRoot, want.Pair.Cert)
	if err != nil {
		return err
	}
	if !found || cert.Fingerprint != want.Fingerprint || cert.Expiry <= 0 || !t.Now().Before(time.Unix(cert.Expiry, 0)) {
		return remote.Errorf(remote.Conflict, "the selected BIG-IP replacement or rollback certificate is missing, expired or changed")
	}
	if _, found, err := c.file(ctx, keyRoot, want.Pair.Key); err != nil || !found {
		if err != nil {
			return err
		}
		return remote.Errorf(remote.Conflict, "the selected BIG-IP private key object is missing")
	}
	if want.Pair.Chain != "none" {
		if _, found, err := c.file(ctx, certRoot, want.Pair.Chain); err != nil || !found {
			if err != nil {
				return err
			}
			return remote.Errorf(remote.Conflict, "the selected BIG-IP chain object is missing")
		}
	}
	if err := c.checkChildren(ctx, value); err != nil {
		return err
	}
	partition, name, _ := splitRef(value)
	if err := c.write(ctx, http.MethodPatch, profilePath(partition, name), profilePatch{Pairs: []pair{want.Pair}}); err != nil {
		return err
	}
	observed, _, found, err := c.selected(ctx, value)
	if err != nil || !found || observed != want {
		return remote.Errorf(remote.Unknown, "BIG-IP did not confirm the requested profile selection")
	}
	return nil
}

func (a *Adapter) Rollback(ctx context.Context, t adapters.Target, bindings []adapters.Binding, previous map[string]adapters.Change) error {
	for _, b := range bindings {
		if change, ok := previous[b.Key()]; ok {
			if err := a.selectPair(ctx, t, b, change); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *Adapter) Applied(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) (bool, error) {
	// Profile read-back observes running config only. A lost disk-save response
	// is parked by the common apply journal for an operator decision.
	_, err := a.forSave(ctx, t, b, change)
	return false, err
}

func (a *Adapter) Apply(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) error {
	c, err := a.forSave(ctx, t, b, change)
	if err != nil {
		return err
	}
	return c.write(ctx, http.MethodPost, configPath, saveBody{Command: "save", Options: []saveOption{{Partitions: "{ " + c.partition + " }"}}})
}

func (a *Adapter) forSave(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) (*client, error) {
	name := change.To
	if !objectName.MatchString(name) {
		name = ""
	}
	state, err := a.ReadBack(ctx, t, name, []adapters.Binding{b})
	if err != nil {
		return nil, err
	}
	if !state.Selects(b.Key(), change.To) {
		return nil, remote.Errorf(remote.Conflict, "the BIG-IP profile selection changed before saving configuration")
	}
	return connect(t)
}
