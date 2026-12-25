package agent

import (
	"crypto"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// A key that was made here is kept in a sealed file by the order it is for. The
// file stays for as long as a stored pair is from that order, so it alone says
// whether the order has a key.

const (
	linuxLocalKeyPurpose = "linux-agent-local-key"
	linuxLocalKeyPrefix  = "local-key-"
	// linuxLocalKeyLife ends the keys of orders that never got a certificate. It
	// leaves time for a request that a person has to approve at the CA.
	linuxLocalKeyLife = 90 * 24 * time.Hour
)

var (
	errLinuxKeyMissing    = errors.New("local_key_missing")
	errLinuxKeyUnreadable = errors.New("local_key_unreadable")
)

type linuxLocalKey struct {
	Key     []byte `json:"key"`
	Request []byte `json:"request"`
}

func (d linuxDelivery) localKeyPath(job string) string {
	return filepath.Join(d.files.state, linuxLocalKeyPrefix+job+".json")
}

func linuxLocalKeyJob(entry fs.DirEntry) (string, bool) {
	job, ok := strings.CutPrefix(entry.Name(), linuxLocalKeyPrefix)
	job, end := strings.CutSuffix(job, ".json")
	return job, ok && end && !entry.IsDir()
}

func (d linuxDelivery) readLocalKey(job string) (linuxLocalKey, error) {
	var stored linuxLocalKey
	data, err := linuxReadPrivate(d.localKeyPath(job), 1<<20)
	if err != nil {
		return stored, err
	}
	var sealed vault.Sealed
	if json.Unmarshal(data, &sealed) != nil {
		return stored, workerchan.ErrInvalid
	}
	value, err := d.vault.Open(job, linuxLocalKeyPurpose, sealed)
	if err != nil {
		return stored, err
	}
	defer value.Zero()
	if json.Unmarshal(value.Reveal(), &stored) != nil {
		return stored, workerchan.ErrInvalid
	}
	return stored, nil
}

func (d linuxDelivery) writeLocalKey(job string, stored linuxLocalKey) error {
	content, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	defer clear(content)
	value := vault.NewSecret(content)
	defer value.Zero()
	sealed, err := d.vault.Seal(job, linuxLocalKeyPurpose, value)
	if err != nil {
		return err
	}
	return linuxWriteJSON(d.localKeyPath(job), sealed)
}

// localKey is the key that was made for an order. Only os.ErrNotExist says that
// there is none.
func (d linuxDelivery) localKey(job string) (crypto.Signer, []byte, error) {
	stored, err := d.readLocalKey(job)
	defer clear(stored.Key)
	if err != nil {
		return nil, nil, err
	}
	secret := vault.NewSecret(stored.Key)
	defer secret.Zero()
	key, err := pki.ParsePKCS8(secret)
	return key, stored.Request, err
}

// createRequest makes the key of an order, or answers with the request it made
// for it before. The key is stored before the server hears of it.
func (d linuxDelivery) createRequest(r workerchan.KeyRequest) (workerchan.RequestResult, error) {
	var result workerchan.RequestResult
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	_, made, err := d.localKey(r.Job)
	if err == nil {
		_, err = r.Check(made)
		result.CSR = made
		return result, err
	}
	if !errors.Is(err, os.ErrNotExist) {
		return result, errors.Join(errLinuxKeyUnreadable, err)
	}
	key, err := pki.GenerateKey(r.Key)
	if err != nil {
		return result, err
	}
	request, err := r.Sign(key)
	if err != nil {
		return result, err
	}
	secret, err := pki.MarshalPKCS8(key)
	if err != nil {
		return result, err
	}
	defer secret.Zero()
	result.CSR = request
	return result, d.writeLocalKey(r.Job, linuxLocalKey{Key: secret.Reveal(), Request: request})
}

// findLocalKey looks for the key that match accepts, and the order it was made
// for. One that cannot be read does not hide the right one. Without the right one
// it can be just that, so the key is not reported as gone.
func (d linuxDelivery) findLocalKey(match func(crypto.Signer) bool) (string, crypto.Signer, error) {
	entries, err := os.ReadDir(d.files.state)
	if err != nil {
		return "", nil, errors.Join(errLinuxKeyUnreadable, err)
	}
	var unread error
	for _, entry := range entries {
		job, ok := linuxLocalKeyJob(entry)
		if !ok {
			continue
		}
		key, _, err := d.localKey(job)
		if err == nil && match(key) {
			return job, key, nil
		}
		if unread == nil && err != nil && !errors.Is(err, os.ErrNotExist) {
			unread = err
		}
	}
	if unread != nil {
		return "", nil, errors.Join(errLinuxKeyUnreadable, unread)
	}
	return "", nil, errLinuxKeyMissing
}

// pruneLocalKey removes a key after its time. The caller knows that no stored
// pair is from its order. A file that cannot be read stays for a repair.
func (d linuxDelivery) pruneLocalKey(entry fs.DirEntry, job string) error {
	info, err := entry.Info()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil || d.clock.Now().Sub(info.ModTime()) < linuxLocalKeyLife {
		return err
	}
	stored, err := d.readLocalKey(job)
	clear(stored.Key)
	if err != nil {
		return nil
	}
	return linuxRemove(d.localKeyPath(job))
}
