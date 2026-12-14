package adapters

import "context"

// Initialization is the reviewed first setup of one binding: the first time
// this server selects a certificate in a place it has never managed. Mode is
// the approved intent (approval.InitializeAdoptServed or
// approval.InitializeFirstActivation, compared as text); Baseline is the
// fingerprint the preflight showed as served ("" for a first activation);
// Target is the fingerprint of the approved version.
type Initialization struct {
	Mode     string
	Baseline string
	Target   string
}

// Intents of a first setup, the same text as the approval's.
const (
	InitializeAdoptServed     = "adopt_served"
	InitializeFirstActivation = "first_activation"
)

// Pins is the one certificate the first setup leaves selected in the place:
// the served baseline when adopting, the target when activating.
func (i Initialization) Pins() string {
	if i.Mode == InitializeAdoptServed {
		return i.Baseline
	}
	return i.Target
}

// InitializationFacts is what a fresh, read-only look at a place allows now.
// It is an observation of the target, never a verification.
type InitializationFacts struct {
	// Mode and Baseline: the intent the place allows now for the target,
	// established positively. "" for every other state.
	Mode     string
	Baseline string
	// NeedsImport: a first activation whose target is not yet on the target
	// as the agent's own import with a usable key.
	NeedsImport bool
	// Done: the place selects exactly the pinned certificate and serves it,
	// as after a completed first setup. Nothing has to be written.
	Done bool
	// Pending: an unfinished first setup is recorded on the target.
	// PendingPins is the fingerprint it pins and PendingMode its intent.
	Pending     bool
	PendingMode string
	PendingPins string
	// Reason is the cause code when Mode is "" and not Done; Settled says
	// that asking again cannot change it until a person changes the target.
	Reason  string
	Settled bool
	// Evidence is the cause evidence for Reason.
	Evidence map[string]any
}

// Matches reports whether the facts still allow exactly the approved intent.
func (f InitializationFacts) Matches(i Initialization) bool {
	return f.Mode != "" && f.Mode == i.Mode && f.Baseline == i.Baseline
}

// BindingInitializer is a target type that can set up a binding for the first
// time, under the single-use approval of that first setup only. Ordinary
// delivery never calls it. Every method but Initialize reads only.
type BindingInitializer interface {
	// InitializationKind reports whether places of this kind can be set up
	// this way at all.
	InitializationKind(b Binding) bool
	// InitializationEndpoint is where this server probes the place after the
	// first setup, found from the place alone, without contacting the target.
	// ok is false when the place does not name one.
	InitializationEndpoint(b Binding) (e Endpoint, ok bool)
	// CheckInitialization refuses what can never work, before anything is
	// sent: the place does not belong to the enrolled host, the certificate
	// does not name it exactly or lacks the usage it needs, or the target's
	// software does not support the first setup.
	CheckInitialization(ctx context.Context, t Target, b Binding, r Request, i Initialization) error
	// ReadInitialization reads the place now. It writes nothing on the target.
	// A failure to observe is an error or a non-settled Reason, never "nothing
	// is there".
	ReadInitialization(ctx context.Context, t Target, b Binding, i Initialization) (InitializationFacts, error)
	// Initialize pins i.Pins() in the place over i.Baseline, and nothing else.
	// It is the only write of a first setup besides the import of a first
	// activation's target. Repeating it with the same arguments resumes an
	// unfinished one on the target; it never adds a second selection.
	Initialize(ctx context.Context, t Target, b Binding, i Initialization) error
}
