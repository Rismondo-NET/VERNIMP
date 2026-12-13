package updater

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/installer"
)

func goodObservation() Observation {
	s := stepState(PhaseRecovery)
	s.State, s.Failed = "Recovery required", PhaseUndoData
	return Observation{Journal: s, Link: "1.0.0", Inventory: "1.0.0", InventoryManifest: s.InstalledManifest, Hold: true, Stopped: true, Daemon: "inactive",
		Helpers: map[string]string{installer.UpdateBackup: "inactive", installer.UpdateRestore: "inactive"},
		Facts:   &Facts{Class: "backup", ArchiveOK: true}}
}

func TestEveryRecoveryChoiceNeedsAHostThatMatchesWhatItExpects(t *testing.T) {
	for _, choice := range []string{ChoiceForward, ChoiceRollback} {
		if no := decide(goodObservation(), choice); len(no) != 0 {
			t.Fatalf("%s refused on a good host: %v", choice, no)
		}
	}
	for name, tc := range map[string]struct {
		edit    func(*Observation)
		choices []string
		reason  string
	}{
		"journal not in recovery":     {func(o *Observation) { o.Journal.Phase = PhaseStop }, both, "not in Recovery required"},
		"hold missing":                {func(o *Observation) { o.Hold = false }, both, "markers"},
		"stopped marker missing":      {func(o *Observation) { o.Stopped = false }, both, "markers"},
		"daemon running":              {func(o *Observation) { o.Daemon = "active" }, both, "daemon must be stopped"},
		"daemon starting":             {func(o *Observation) { o.Daemon = "activating" }, both, "daemon must be stopped"},
		"a helper running":            {func(o *Observation) { o.Helpers[installer.UpdateRestore] = "activating" }, both, "must not be running"},
		"data directory unidentified": {func(o *Observation) { o.IdentityErr = "the recorded data directory cannot be identified" }, both, "data directory"},
		"the update committed":        {func(o *Observation) { o.Inventory = "2.0.0" }, both, "may have committed"},
		"the manifest differs":        {func(o *Observation) { o.InventoryManifest = strings.Repeat("0", 64) }, both, "may have committed"},
		"no archive recorded":         {func(o *Observation) { o.Journal.Archive = "" }, both, "no pre-update archive"},
		"not inspected":               {func(o *Observation) { o.Facts, o.FactsErr = nil, "helper failed" }, both, "not inspected"},
		"archive unusable":            {func(o *Observation) { o.Facts = &Facts{ArchiveOK: false, Detail: "tampered"} }, both, "cannot be used"},
		"new tree damaged":            {func(o *Observation) { o.CandidateErr = "the release tree does not verify" }, []string{ChoiceForward}, "new release tree"},
		"previous tree damaged":       {func(o *Observation) { o.PreviousErr = "the release tree does not verify" }, []string{ChoiceRollback}, "previous release tree"},
		"database of another origin":  {func(o *Observation) { o.Facts = &Facts{Class: "unknown", ArchiveOK: true} }, both, "unknown"},
		"database missing":            {func(o *Observation) { o.Facts = &Facts{Class: "missing", ArchiveOK: true} }, []string{ChoiceForward}, "missing"},
	} {
		t.Run(name, func(t *testing.T) {
			o := goodObservation()
			tc.edit(&o)
			for _, choice := range tc.choices {
				no := decide(o, choice)
				if len(no) == 0 || !strings.Contains(strings.Join(no, "|"), tc.reason) {
					t.Fatalf("%s: refusals %v, want one containing %q", choice, no, tc.reason)
				}
			}
			for _, choice := range []string{ChoiceForward, ChoiceRollback} {
				if !contains(tc.choices, choice) && len(decide(o, choice)) != 0 {
					t.Fatalf("%s was refused for a condition that does not concern it: %v", choice, decide(o, choice))
				}
			}
		})
	}
	if no := decide(goodObservation(), "ignore"); len(no) == 0 {
		t.Fatal("an unknown choice")
	}
	o := goodObservation()
	o.Facts = &Facts{Class: "missing", ArchiveOK: true}
	if no := decide(o, ChoiceRollback); len(no) != 0 {
		t.Fatalf("a rollback after a crash inside the restore (no live database) was refused: %v", no)
	}
}

var both = []string{ChoiceForward, ChoiceRollback}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestRecoveryReportShowsJournalAndHostFacts(t *testing.T) {
	var out bytes.Buffer
	describe(&out, goodObservation())
	for _, want := range []string{"phase:", "recovery", "current link:", "hold / stopped:   true / true", "database files:   backup", "new tree:         intact"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "github_pat") {
		t.Fatal("the report carries a token")
	}
}

func abortObservation() Observation {
	s := stepState(PhaseRecovery)
	s.State, s.Failed, s.Archive, s.Installed, s.Previous = "Recovery required", PhaseAbortReady, "", "1.0.0", "1.0.0"
	return Observation{Journal: s, Link: "1.0.0", Inventory: "1.0.0", InventoryManifest: s.PreviousManifest, Hold: true, Stopped: true, Daemon: "inactive",
		Helpers: map[string]string{installer.UpdateBackup: "inactive", installer.UpdateRestore: "inactive"}, FactsErr: "not inspected"}
}

func TestAbortNeedsTheJournalToProveThatTheNewReleaseNeverRan(t *testing.T) {
	if no := decide(abortObservation(), ChoiceAbort); len(no) != 0 {
		t.Fatalf("refused on a good host: %v", no)
	}
	for name, tc := range map[string]struct {
		edit   func(*Observation)
		reason string
	}{
		"the new release was started":     {func(o *Observation) { o.Journal.Opened = true }, "was started"},
		"the failed step is not an abort": {func(o *Observation) { o.Journal.Failed = PhaseUndoData }, "does not prove"},
		"no hold":                         {func(o *Observation) { o.Hold = false }, "hold marker"},
		"the restore helper runs":         {func(o *Observation) { o.Helpers[installer.UpdateRestore] = "activating" }, "must not be running"},
		"the installer says it committed": {func(o *Observation) { o.Inventory = "2.0.0" }, "may have committed"},
		"another manifest":                {func(o *Observation) { o.InventoryManifest = strings.Repeat("0", 64) }, "may have committed"},
		"the previous tree is damaged":    {func(o *Observation) { o.PreviousErr = "the release tree does not verify" }, "previous release tree"},
		"the link points elsewhere":       {func(o *Observation) { o.Link = "9.9.9" }, "neither the previous nor the new"},
		"the data directory is unknown":   {func(o *Observation) { o.IdentityErr = "the recorded data directory cannot be identified" }, "data directory"},
		"not in recovery":                 {func(o *Observation) { o.Journal.Phase = PhaseStop }, "not in Recovery"},
	} {
		t.Run(name, func(t *testing.T) {
			o := abortObservation()
			tc.edit(&o)
			if no := decide(o, ChoiceAbort); len(no) == 0 || !strings.Contains(strings.Join(no, "|"), tc.reason) {
				t.Fatalf("refusals %v, want one containing %q", no, tc.reason)
			}
		})
	}
	// A running daemon does not stop an abort (a failed release step leaves it running),
	// and a failed unit is not a running one.
	o := abortObservation()
	o.Daemon = "active"
	o.Helpers[installer.UpdateBackup] = "failed"
	if no := decide(o, ChoiceAbort); len(no) != 0 {
		t.Fatalf("%v", no)
	}
}

func TestForwardAndRollbackPointToAbortWhenThereIsNoArchive(t *testing.T) {
	no := decide(abortObservation(), ChoiceForward)
	if !strings.Contains(strings.Join(no, "|"), "use abort") {
		t.Fatalf("%v", no)
	}
}

func TestAFailedUnitDoesNotBlockTheInspectionAndStatusNamesTheResetCommand(t *testing.T) {
	o := goodObservation()
	o.Daemon = "failed"
	o.Helpers[installer.UpdateRestore] = "failed"
	if no := decide(o, ChoiceForward); len(no) != 0 {
		t.Fatalf("a failed (stopped) unit refused a choice: %v", no)
	}
	var out bytes.Buffer
	describe(&out, o)
	for _, want := range []string{"systemctl reset-failed " + daemon, "systemctl reset-failed " + installer.UpdateRestore} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "reset-failed "+installer.UpdateBackup) {
		t.Fatal("named a unit that is not failed")
	}
	var clean bytes.Buffer
	describe(&clean, goodObservation())
	if strings.Contains(clean.String(), "reset-failed") {
		t.Fatal("reset-failed advice without a failed unit")
	}
}
