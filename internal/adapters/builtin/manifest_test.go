package builtin

import (
	"slices"
	"testing"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
)

// The console asks for an address and a credential in the words of the target.
// A kind that does not name them would leave the person guessing.
func TestEveryKindSaysHowToConnect(t *testing.T) {
	manifests := Registry().Manifests()
	for _, build := range Persistent() {
		manifests = append(manifests, build(nil).Manifest())
	}
	for _, m := range manifests {
		if m.Capabilities.AsyncExternalActor || m.Capabilities.InProcess {
			continue
		}
		if len(m.Setup) == 0 || len(m.Setup) > 3 {
			t.Errorf("%s has %d steps to its credential, want 1 to 3", m.Type, len(m.Setup))
		}
		for _, step := range m.Setup {
			if utf8.RuneCountInString(step) > 220 {
				t.Errorf("%s: step is too long to read at a glance: %q", m.Type, step)
			}
		}
		own := m.Connection != nil && m.Connection.CredentialKind == adapters.CertificateAssertion && len(m.Connection.AlternativeCredentialKinds) == 0
		if !own && (m.SignIn == nil || m.SignIn.Credential == "") {
			t.Errorf("%s does not name its credential", m.Type)
		}
		if m.Connection == nil && m.SignIn != nil && m.SignIn.Port == 0 {
			t.Errorf("%s has an address and no usual port", m.Type)
		}
	}
}

// The console shows words instead of stored values, and one field for each way
// to name a place. Both have to match what the adapter accepts.
func TestChoicesOfAPlace(t *testing.T) {
	manifests := Registry().Manifests()
	for _, build := range Persistent() {
		manifests = append(manifests, build(nil).Manifest())
	}
	for _, m := range manifests {
		for _, k := range m.BindingKinds {
			for _, w := range k.OneOf {
				if !slices.Contains(k.Params, w.Param) || w.Label == "" || w.Field == "" {
					t.Errorf("%s: %+v is no way to name the place", k.Kind, w)
				}
			}
			for _, o := range k.Options {
				for v := range o.Words {
					if !slices.Contains(o.Values, v) {
						t.Errorf("%s: %s has words for %q, which it does not offer", k.Kind, o.Name, v)
					}
				}
				if len(o.Words) != 0 && len(o.Words) != len(o.Values) {
					t.Errorf("%s: %s has words for only some of its values", k.Kind, o.Name)
				}
			}
		}
	}
}
