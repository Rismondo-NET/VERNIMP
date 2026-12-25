package agent

import (
	"bufio"
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

// The Windows payload keeps the first setup of the LDAPS binding in its own
// journal, ldaps-initialize.jsonl in the state directory (State.ps1,
// Set-WorkerLdapsInitEvent). Uninstalling the agent keeps that directory, so
// the record survives an uninstall. Warn before interrupting recovery.

const ldapsSetupJournal = "ldaps-initialize.jsonl"

// Kept in one sentence for both records: how to look before the agent is gone.
func checkBeforeUninstall() string {
	return " Before you uninstall, run this in an elevated console:\n" + cause.HostScript("Status-Worker")
}

func unreadableSetup() string {
	return "\n\nThe LDAPS setup record cannot be read." + checkBeforeUninstall()
}

var ldapsSetupFingerprint = regexp.MustCompile(`^[a-f0-9]{64}$`)
var ldapsOperationID = regexp.MustCompile(`^[a-z0-9_]{1,80}$`)
var ldapsDCName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

// Keep the spelling and shape of Set-WorkerLdapsInitEvent. JSON v2 rejects
// duplicate names and matches field names case-sensitively. Raw values let us
// distinguish an absent optional field from an explicit null.
type ldapsEvent map[string]jsontext.Value

func (e ldapsEvent) text(name string) string {
	var s string
	if v := e[name]; v.Kind() != '"' || json.Unmarshal(v, &s) != nil {
		return "\x00"
	}
	return s
}

func (e ldapsEvent) validClose(phase string) bool {
	n := len(e)
	_, byAdmin := e["by"]
	if byAdmin {
		if e.text("by") != "administrator" {
			return false
		}
		n--
	}
	if n == 0 {
		return !byAdmin
	}
	if n != 1 {
		return false
	}
	if phase == "init_recovered" {
		p := e.text("place")
		return p == "returned" || !byAdmin && (p == "changed" || p == "unknown")
	}
	others, err := strconv.Atoi(string(e["others"]))
	return err == nil && others >= 0 && others <= 4096 && (!byAdmin || others == 0)
}

// Both journals are append-only. A missing final LF can mean a torn write
// even if the last fragment happens to parse as JSON.
func journalLine(r *bufio.Reader, first bool) ([]byte, error) {
	b, err := r.ReadSlice('\n')
	if err != nil {
		if len(b) != 0 {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	b = bytes.TrimSuffix(b[:len(b)-1], []byte{'\r'})
	if first {
		b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	}
	if len(b) == 0 || bytes.ContainsRune(b, '\r') {
		return nil, errors.New("invalid journal line")
	}
	return b, nil
}

// openLdapsSetup reads the record: the fingerprint of the certificate an
// unfinished first setup added or was adding, "" when none is open. An error
// means the record could not be read, which never shows that none is open.
func openLdapsSetup(r io.Reader, intents map[string]bool) (string, error) {
	// Read one byte past the budget. A truncated prefix that happens to end
	// with a complete row cannot establish that the journal is settled.
	limited := &io.LimitedReader{R: r, N: (4 << 20) + 1}
	lines := bufio.NewReaderSize(limited, 4*4096+5)
	invalid := errors.New("the first LDAPS setup journal cannot be read")
	var id, dc, open, phase string
	for first := true; ; first = false {
		raw, err := journalLine(lines, first)
		if err == io.EOF {
			break
		}
		var row ldapsEvent
		var binding struct {
			Kind   string `json:"kind"`
			Params struct {
				DC string `json:"dc_fqdn"`
			} `json:"params"`
		}
		if err != nil || utf8.RuneCount(raw) > 4096 || json.Unmarshal(raw, &row) != nil ||
			json.Unmarshal(row["binding"], &binding, json.RejectUnknownMembers(true)) != nil ||
			!ldapsOperationID.MatchString(row.text("id")) || binding.Kind != "ldaps" ||
			len(binding.Params.DC) > 253 || !ldapsDCName.MatchString(binding.Params.DC) {
			return "", invalid
		}
		op, event := row.text("id"), row.text("phase")
		delete(row, "id")
		delete(row, "phase")
		delete(row, "binding")
		// Match the transitions in Set-WorkerLdapsInitEvent. A row for another
		// operation or controller cannot close a setup on this one.
		if event == "init_intent" {
			written, baseline, mode := row.text("written"), row.text("baseline"), row.text("mode")
			if open != "" || len(row) != 3 || !ldapsSetupFingerprint.MatchString(written) ||
				!(mode == "first_activation" && baseline == "" || mode == "adopt_served" && baseline == written) {
				return "", invalid
			}
			id, dc, open, phase = op, binding.Params.DC, written, event
			intents[id] = true
			continue
		}
		if open == "" || op != id || binding.Params.DC != dc {
			return "", invalid
		}
		switch event {
		case "init_written":
			if phase != "init_intent" || len(row) != 0 {
				return "", invalid
			}
		case "init_recover", "init_abandoned":
			if phase != "init_intent" && phase != "init_written" ||
				event == "init_recover" && len(row) != 0 || event == "init_abandoned" && !row.validClose(event) {
				return "", invalid
			}
		case "init_done":
			if phase != "init_written" || len(row) != 1 || row.text("observed") != open {
				return "", invalid
			}
		case "init_recovered":
			if phase != "init_recover" || !row.validClose(event) {
				return "", invalid
			}
		default:
			return "", invalid
		}
		phase = event
		if phase == "init_done" || phase == "init_abandoned" || phase == "init_recovered" {
			open = ""
		}
	}
	if limited.N == 0 {
		return "", invalid
	}
	return open, nil
}

// The payload accepts a setup event only for an operation it previously
// recorded. Scan the main journal for those IDs without retaining reports.
func recordedSetupIntents(state string, needed map[string]bool) bool {
	if len(needed) == 0 {
		return true
	}
	f, err := os.Open(filepath.Join(state, "journal.jsonl"))
	if err != nil {
		return false
	}
	defer f.Close()
	lines := bufio.NewReaderSize(f, 4*131072+5)
	for first := true; len(needed) > 0; first = false {
		raw, err := journalLine(lines, first)
		var row struct {
			ID    string `json:"id"`
			Phase string `json:"phase"`
		}
		if err != nil || utf8.RuneCount(raw) > 131072 || json.Unmarshal(raw, &row) != nil {
			return false
		}
		if row.Phase == "intent" {
			delete(needed, row.ID)
		}
	}
	return true
}

// ldapsSetupNotice is the paragraph the uninstall confirmation adds while a
// first LDAPS setup is open on this host, or its record cannot be read.
func ldapsSetupNotice(state string) string {
	f, err := os.Open(filepath.Join(state, ldapsSetupJournal))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	fingerprint := ""
	intents := make(map[string]bool)
	if err == nil {
		fingerprint, err = openLdapsSetup(f, intents)
		_ = f.Close()
	}
	if err != nil || !recordedSetupIntents(state, intents) {
		return unreadableSetup()
	}
	if fingerprint == "" {
		return ""
	}
	return "\n\nLDAPS setup is unfinished. Uninstalling keeps the record but stops recovery. NTDS Personal may still contain the certificate with SHA-256 " +
		fingerprint + ". Review the original job in VERNIMP before uninstalling."
}
