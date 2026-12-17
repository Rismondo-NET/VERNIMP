package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"runtime"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// Report is what the root updater says about itself in every status file it
// writes (updates.StatusFile, which the service reads), under "updater":
//
//	"updater": {"executableSha256": "<hex>", "capabilities": ["database-sets-v1"]}
//
// It is data, not a version: a reader decides from the capability names, and
// binds the claim to the installed executable by comparing the digest with
// the digest of /opt/vernimp/vernimp-updater, the file that the root unit and
// both helper units run. A status without the field was written by an
// updater that reports nothing; a digest that does not match was written by
// another executable than the one installed now. Both mean "not known".
type Report struct {
	Executable   string   `json:"executableSha256"`
	Capabilities []string `json:"capabilities"`
}

// maxExecutable bounds the digest of the running executable.
const maxExecutable = 512 << 20

// selfReport describes the running executable. On Linux it reads
// /proc/self/exe, the file this process was started from even when the path
// has been replaced since (RefreshUpdater replaces it after a commit). Nil
// when it cannot be read: the status is then written as before reports.
func selfReport() *Report {
	var f *os.File
	var err error
	if runtime.GOOS == "linux" {
		f, err = os.Open("/proc/self/exe")
	} else {
		var p string
		if p, err = os.Executable(); err == nil {
			f, err = os.Open(p)
		}
	}
	if err != nil {
		return nil
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxExecutable+1))
	if err != nil || n > maxExecutable || n == 0 {
		return nil
	}
	return &Report{Executable: hex.EncodeToString(h.Sum(nil)), Capabilities: capabilities()}
}

// statusWithReport is updates' own status record with the report beside it.
// Without a report the bytes are exactly updates.MarshalStatus's.
type statusWithReport struct {
	updates.Status
	PublisherProof *updates.Signature `json:"publisherSignature,omitempty"`
	Updater        *Report            `json:"updater,omitempty"`
}

func marshalStatus(s updates.Status, proof *updates.Signature, r *Report) ([]byte, error) {
	if r == nil {
		return updates.MarshalStatus(s, proof)
	}
	return json.Marshal(statusWithReport{Status: s, PublisherProof: proof, Updater: r})
}
