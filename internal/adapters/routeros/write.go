package routeros

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// This file is the only code that changes a router. allowed lists everything
// it may send.

const (
	fileMenu        = "/file"
	certificateMenu = "/certificate"
	importCommand   = "/certificate/import"
	serviceMenu     = "/ip/service"
	sstpMenu        = "/interface/sstp-server/server"
	// The manual limits the contents of a file over the API to less than 60 KiB.
	maxFile = 60<<10 - 1
)

var (
	// Records have IDs like *1F, files like **1YirucSw6tv78kz. The ID of a file
	// grows with its name: 57 characters for a name of 36.
	recordID = regexp.MustCompile(`^\*{1,2}[0-9A-Za-z]{1,200}$`)
	ownFile  = regexp.MustCompile(`^(vernimp-(ca-)?[0-9a-f]{24})\.crt$`)
	// passphrase is what newPassphrase makes.
	passphrase = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type fileBody struct {
	Name     string `json:"name"`
	Contents string `json:"contents"`
}

type importBody struct {
	File        string `json:"file-name"`
	Name        string `json:"name"`
	Passphrase  string `json:"passphrase"`
	Trusted     string `json:"trusted"`
	NoKeyExport string `json:"no-key-export"`
}

type selectBody struct {
	Certificate string `json:"certificate"`
}

func allowed(method, path string, body any) bool {
	id := func(menu string) bool {
		rest, ok := strings.CutPrefix(path, menu+"/")
		return ok && recordID.MatchString(rest)
	}
	switch b := body.(type) {
	case fileBody:
		return method == http.MethodPut && path == fileMenu && ownFile.MatchString(b.Name) && b.Contents != "" && len(b.Contents) <= maxFile
	case importBody:
		file := ownFile.FindStringSubmatch(b.File)
		return method == http.MethodPost && path == importCommand && file != nil && b.Name == file[1] && b.Trusted == "no" && b.NoKeyExport == "yes" &&
			(file[2] != "" && b.Passphrase == "" || file[2] == "" && passphrase.MatchString(b.Passphrase))
	case selectBody:
		return b.Certificate != "" && (method == http.MethodPatch && id(serviceMenu) || method == http.MethodPost && path == sstpMenu+"/set")
	case nil:
		return method == http.MethodDelete && (id(fileMenu) || id(certificateMenu))
	}
	return false
}

func write(ctx context.Context, t adapters.Target, method, path string, body, out any) error {
	if !allowed(method, path, body) {
		return remote.Errorf(remote.Terminal, "this RouterOS operation is outside the write allowlist")
	}
	_, err := exchange(ctx, t, method, path, nil, body, out)
	return err
}

// removeLeftovers deletes every file of VERNIMP, for whichever certificate it
// was: RouterOS keeps the file of a refused import, and a crash can leave one.
// Deliveries to one router run one after the other, so none of them is in use.
func removeLeftovers(ctx context.Context, t adapters.Target) error {
	rows, _, err := list(ctx, t, fileMenu, nil, "name")
	if err != nil {
		return err
	}
	for _, r := range rows {
		if !ownFile.MatchString(r["name"]) {
			continue
		}
		err := error(remote.Errorf(remote.Conflict, "RouterOS listed a file without a usable ID"))
		if recordID.MatchString(r[".id"]) {
			err = write(ctx, t, http.MethodDelete, fileMenu+"/"+r[".id"], nil, nil)
		}
		if err != nil {
			return fileLeft(r["name"], err)
		}
	}
	return nil
}

func fileLeft(file string, err error) error {
	return cause.With(remote.New(remote.KindOf(err), "the file "+file+" may still be on the router", err), cause.RouterOSFileLeft, map[string]any{"file": file})
}

// importFile uploads one PEM file and imports it under name. The router deletes
// the file with the import. If the import fails, VERNIMP deletes it.
func importFile(ctx context.Context, t adapters.Target, name string, contents []byte, passphrase string) (err error) {
	if err := removeLeftovers(ctx, t); err != nil {
		return err
	}
	file := name + ".crt"
	if err := write(ctx, t, http.MethodPut, fileMenu, fileBody{Name: file, Contents: string(contents)}, nil); err != nil && remote.KindOf(err) != remote.Unknown {
		return err
	} else if err != nil {
		return cleanUp(ctx, t, file, err)
	}
	var results []record
	err = write(ctx, t, http.MethodPost, importCommand, importBody{File: file, Name: name, Passphrase: passphrase, Trusted: "no", NoKeyExport: "yes"}, &results)
	var coded *cause.Coded
	switch {
	case err != nil && (remote.KindOf(err) != remote.Terminal || errors.As(err, &coded)):
	case err == nil && (len(results) != 1 || results[0]["certificates-imported"] == ""):
		err = remote.Errorf(remote.Unknown, "RouterOS did not confirm the import")
	case err != nil || results[0]["certificates-imported"] != "1" || passphrase != "" && results[0]["private-keys-imported"] != "1":
		err = cause.With(remote.Errorf(remote.Terminal, "RouterOS imported nothing from the file"), cause.RouterOSImportRefused, nil)
	}
	if err != nil {
		return cleanUp(ctx, t, file, err)
	}
	return nil
}

// cleanUp removes the file after a failed import and returns why that failed. If
// the file may still be there, the result names it.
func cleanUp(ctx context.Context, t adapters.Target, file string, failed error) error {
	ctx, cancel := clock.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := removeLeftovers(ctx, t); err != nil {
		return fileLeft(file, failed)
	}
	return failed
}

// newPassphrase makes the password for one upload. It exists only in memory.
func newPassphrase() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

func (a *Adapter) Import(ctx context.Context, t adapters.Target, r adapters.Request, name string) error {
	_, err := a.ImportWithOrigin(ctx, t, r, name)
	return err
}

// ImportWithOrigin imports the certificate and its key from one file. The key in
// it is encrypted. Only a certificate that this very call created counts as
// created.
func (*Adapter) ImportWithOrigin(ctx context.Context, t adapters.Target, r adapters.Request, name string) (adapters.ImportOrigin, error) {
	if err := checkVersion(ctx, t); err != nil {
		return "", err
	}
	all, _, err := certificates(ctx, t)
	if err != nil {
		return "", err
	}
	intended, err := objectName(all, r)
	if err != nil {
		return "", err
	}
	if intended != name {
		return "", remote.Errorf(remote.Conflict, "the certificates of RouterOS changed after planning")
	}
	if named(all, name) != nil {
		return "", nil
	}
	key, err := pki.ParsePKCS8(r.Key)
	if err != nil || pki.KeyMatchesCertificate(key, r.Bundle.Leaf) != nil {
		return "", remote.Errorf(remote.Terminal, "RouterOS requires the private key of this certificate")
	}
	password := newPassphrase()
	encrypted, err := pki.EncryptTraditionalPEM(key, []byte(password))
	if err != nil {
		return "", remote.Errorf(remote.Terminal, "RouterOS takes only RSA and ECDSA keys")
	}
	if err := importFile(ctx, t, name, append(pki.EncodeCertificatesPEM(r.Bundle.Leaf), encrypted...), password); err != nil {
		return "", err
	}
	if all, _, err = certificates(ctx, t); err != nil {
		return "", remote.Errorf(remote.Unknown, "the RouterOS import is not read back yet")
	}
	if c := named(all, name); c == nil || c.fingerprint != r.Fingerprint || !c.key {
		// RouterOS answers like this if it holds the key under another name.
		return "", cause.With(remote.Errorf(remote.Terminal, "RouterOS does not show the imported certificate with its key"), cause.RouterOSImportNotShown, nil)
	}
	return adapters.CreatedObject, nil
}

func (*Adapter) ImportChain(ctx context.Context, t adapters.Target, r adapters.Request) error {
	all, _, err := certificates(ctx, t)
	if err != nil {
		return err
	}
	for _, i := range missingChain(all, r) {
		c := r.Bundle.Chain[i]
		name := chainName(pki.Fingerprint(c))
		if named(all, name) != nil {
			return remote.Errorf(remote.Conflict, "the RouterOS certificate %s is a different one; it is not overwritten", name)
		}
		if err := importFile(ctx, t, name, pki.EncodeCertificatesPEM(c), ""); err != nil {
			return err
		}
	}
	return nil
}

func (*Adapter) Bind(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) error {
	return selectAt(ctx, t, b, c, false)
}

// selectAt changes one selection. A name can stand for another certificate by
// now, so it compares the fingerprints of both sides.
func selectAt(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change, restoring bool) error {
	p, err := resolve(b)
	if err != nil {
		return err
	}
	if c.To == "" && p.AffectsControlChannel {
		return remote.Errorf(remote.Terminal, "the RouterOS web server needs a certificate; an empty selection would lock VERNIMP out")
	}
	all, _, err := certificates(ctx, t)
	if err != nil {
		return err
	}
	if c.To != "" {
		if to := named(all, c.To); to == nil || !to.key || to.fingerprint == "" || to.fingerprint != c.ToFingerprint {
			return remote.Errorf(remote.Conflict, "RouterOS no longer holds the certificate to select, with its key, under the name %s", c.To)
		}
	}
	now, err := selections(ctx, t, []place{p})
	if err != nil {
		return err
	}
	s, found := now[p.Kind]
	if !found {
		return missingPlace(p)
	}
	if s.certificate == c.To {
		return nil
	}
	if (s.off || s.invalid) && !restoring {
		return placeOff(p)
	}
	if s.certificate != c.From {
		return selectionChanged(p)
	}
	if from := named(all, c.From); c.FromFingerprint != "" && (from == nil || from.fingerprint != c.FromFingerprint) {
		return selectionChanged(p)
	}
	body := selectBody{Certificate: c.To}
	if c.To == "" {
		body.Certificate = none
	}
	if p.service {
		return write(ctx, t, http.MethodPatch, serviceMenu+"/"+s.id, body, nil)
	}
	return write(ctx, t, http.MethodPost, sstpMenu+"/set", body, nil)
}

func (*Adapter) Rollback(ctx context.Context, t adapters.Target, bs []adapters.Binding, previous map[string]adapters.Change) error {
	for _, b := range bs {
		if c, ok := previous[b.Key()]; ok {
			if err := selectAt(ctx, t, b, c, true); err != nil {
				return err
			}
		}
	}
	return nil
}
