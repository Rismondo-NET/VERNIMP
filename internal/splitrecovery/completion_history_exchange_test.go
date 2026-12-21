package splitrecovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Build the complete tagged chain independently of the production encoders.
func (f completionFixture) historyFiles(t *testing.T) map[string][]byte {
	t.Helper()
	reserved := reservationWant(t, f.dir, f.v, f.w)
	compact, compacted := f.want(t)
	publish, published := f.publishWant(t)
	active := f.expectedBytes(t, published)
	return map[string][]byte{
		flipReservationFile: reserved, flipConfirmationFile: confirmationWant(t, f.v, reserved, f.w),
		compactReservationFile: compact, compactReceiptFile: compacted,
		publishReservationFile: publish, publishReceiptFile: published,
		activationExpectationFile: active, completionExpectationFile: f.completionBytes(t, active),
	}
}

func putHistoryFiles(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for name, raw := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCompletionHistoryExchange(t *testing.T) {
	ctx, f := t.Context(), historicalCompletion(t)
	for _, name := range historyNames() {
		t.Run(name, func(t *testing.T) {
			other := f
			// Every replacement authenticates under the same installation and
			// purpose, but belongs to another witness or predecessor chain.
			switch name {
			case flipReservationFile, flipConfirmationFile, compactReservationFile:
				other.w.CellInventoryMAC[0] ^= 1
			case compactReceiptFile:
				other.anchor[0] ^= 1
			case publishReservationFile, publishReceiptFile:
				other.qMain[0] ^= 1
			case activationExpectationFile:
				other.mac[0] ^= 1
			case completionExpectationFile:
				other.ms++ // Different A, still before C.
			}
			raw := other.historyFiles(t)[name]
			if bytes.Equal(raw, preparedBytes(t, f.dir, name)) {
				t.Fatal("unchanged replacement fixture")
			}
			path, saved := filepath.Join(f.dir, name), filepath.Join(t.TempDir(), "saved")
			if err := os.Rename(path, saved); err != nil {
				t.Fatal(err)
			}
			putHistoryFiles(t, f.dir, map[string][]byte{name: raw})
			f.refuseHistory(t, ctx)
			if !bytes.Equal(raw, preparedBytes(t, f.dir, name)) {
				t.Fatal("replaced entry modified")
			}
			if err := os.Rename(path, saved+".other"); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(saved, path); err != nil {
				t.Fatal(err)
			}
			f.history(t)
		})
	}
}

func TestCompletionHistorySignedContradiction(t *testing.T) {
	base := historicalCompletion(t)
	for _, fault := range []string{"empty cell", "alias pairs", "bad A", "A before F", "A reuses Q", "bad C", "C before A",
		"C reuses A", "missing C MAC", "C reuses file", "different F copy", "different paths", "missing A tag", "duplicate field", "oversize", "malformed"} {
		t.Run(fault, func(t *testing.T) {
			f := base
			f.dir = reservationDir(t)
			// Re-sign every successor as well: bad semantics cannot be hidden
			// behind internally consistent predecessor hashes and valid tags.
			switch fault {
			case "empty cell":
				f.main = [32]byte{}
			case "alias pairs":
				f.qAnchor = f.anchor
			case "bad A":
				f.head.Rows--
			case "A before F":
				f.ms = f.w.FlipMS - 1
			case "A reuses Q":
				f.mac = f.w.PlatformInventoryMAC
			case "bad C":
				f.completed.Seq++
				f.completed.Rows++
			case "C before A":
				f.completedMS = f.ms - 1
			case "C reuses A":
				f.completedMAC = f.mac
			case "missing C MAC":
				f.completedMAC = [32]byte{}
			case "C reuses file":
				f.completedMAC = f.qMain
			}
			files := f.historyFiles(t)
			active, completed := files[activationExpectationFile], files[completionExpectationFile]
			body := completed[:len(completed)-sha256.Size]
			switch fault {
			case "different F copy", "different paths":
				// Even when linked to the right compact receipt, the copy must
				// repeat its exact F pair and the independently pinned paths.
				pub := files[publishReservationFile]
				old := f.main
				if fault == "different paths" {
					old = f.w.Ref.StagedPathSHA256
				}
				other := old
				other[0] ^= 1
				encode := func(value [32]byte) []byte {
					b, err := json.Marshal(value)
					if err != nil {
						t.Fatal(err)
					}
					return b
				}
				changed := bytes.Replace(pub[:len(pub)-sha256.Size], encode(old), encode(other), 1)
				changed = signedIntent(t, f.v, publishReservationPurpose, changed)
				if bytes.Equal(changed, pub) {
					t.Fatal("unchanged copy reservation")
				}
				receipt, err := publishReceiptBody(f.v.CurrentVersion(), sha256.Sum256(changed))
				if err != nil {
					t.Fatal(err)
				}
				files[publishReservationFile] = changed
				files[publishReceiptFile] = signedIntent(t, f.v, publishReceiptPurpose, receipt)
				files[activationExpectationFile] = f.expectedBytes(t, files[publishReceiptFile])
				files[completionExpectationFile] = f.completionBytes(t, files[activationExpectationFile])
			case "missing A tag":
				files[completionExpectationFile] = f.completionBytes(t, active[:len(active)-sha256.Size])
			case "duplicate field":
				duplicate := append([]byte(`{"CompletedMS":0,`), body[1:]...)
				files[completionExpectationFile] = signedIntent(t, f.v, completionExpectationPurpose, duplicate)
			case "oversize":
				files[completionExpectationFile] = make([]byte, maxEvidenceSize+1)
			case "malformed":
				files[completionExpectationFile] = signedIntent(t, f.v, completionExpectationPurpose, []byte("{"))
			}
			putHistoryFiles(t, f.dir, files)
			f.refuseHistory(t, t.Context())
		})
	}
}

func TestCompletionHistoryNotObservation(t *testing.T) {
	ctx, f := t.Context(), historicalCompletion(t)
	before := f.history(t)
	other := f
	other.completedMAC[0] ^= 1
	// A self-consistent replacement C for the same A cannot be detected by
	// historical digests. The actual C observation must still match separately.
	path := filepath.Join(f.dir, completionExpectationFile)
	if err := os.Rename(path, filepath.Join(t.TempDir(), "saved")); err != nil {
		t.Fatal(err)
	}
	putHistoryFiles(t, f.dir, map[string][]byte{completionExpectationFile: other.historyFiles(t)[completionExpectationFile]})
	if f.history(t) != before || f.checkCompletion(ctx) != errCompletionExpectation || other.checkCompletion(ctx) != nil {
		t.Fatal("history confused with independent verification of C")
	}
}
