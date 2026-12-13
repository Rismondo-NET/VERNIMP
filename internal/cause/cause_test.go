package cause_test

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestEveryCodeIsUniqueAndLabelled(t *testing.T) {
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fragments, err := filepath.Glob("../../web/static/causes/*.js")
	if err != nil || len(fragments) == 0 {
		t.Fatalf("find console cause fragments: %v (%d found)", err, len(fragments))
	}
	labels := map[string]string{}
	property := regexp.MustCompile(`(?m)^    ([a-z0-9_]+): `)
	for _, path := range fragments {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range property.FindAllStringSubmatch(string(src), -1) {
			code := match[1]
			if first, dup := labels[code]; dup {
				t.Errorf("console label for %q appears in %s and %s", code, first, path)
			}
			labels[code] = path
		}
	}

	fset := token.NewFileSet()
	codes := map[string]string{}
	for _, path := range sources {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			group, ok := decl.(*ast.GenDecl)
			if !ok || group.Tok != token.CONST {
				continue
			}
			for _, spec := range group.Specs {
				row := spec.(*ast.ValueSpec)
				for i, name := range row.Names {
					if !name.IsExported() {
						continue
					}
					where := fset.Position(name.Pos()).String()
					if i >= len(row.Values) {
						t.Errorf("%s: %s must have its own string value", where, name)
						continue
					}
					lit, ok := row.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Errorf("%s: %s must be a string literal", where, name)
						continue
					}
					code, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					if first, dup := codes[code]; dup {
						t.Errorf("%s: %q is already declared at %s", where, code, first)
					}
					codes[code] = where
					if labels[code] == "" {
						t.Errorf("%s: console label missing for %q", where, code)
					}
				}
			}
		}
	}
	if len(codes) == 0 {
		t.Fatal("no cause codes found")
	}
}

func TestOfPrefersTheCauseAnErrorCarries(t *testing.T) {
	base := remote.Errorf(remote.Retryable, "the device did not answer")
	err := fmt.Errorf("verify: %w", cause.With(base, cause.ServedOtherCertificate, map[string]any{"endpoint": "10.0.0.1:443"}))
	got := cause.Of(err)
	if got.Code != cause.ServedOtherCertificate || got.Evidence["endpoint"] != "10.0.0.1:443" {
		t.Errorf("got %+v", got)
	}
	if !errors.Is(err, base) || !strings.Contains(err.Error(), "did not answer") {
		t.Errorf("the wrapped error must stay what it was: %v", err)
	}
}

func TestOfClassifiesWhatNothingAttached(t *testing.T) {
	for kind, want := range map[remote.Kind]string{
		remote.Unauthorized: cause.CredentialRejected,
		remote.RateLimited:  cause.DeviceRateLimited,
		remote.Conflict:     cause.DeviceStateChanged,
		remote.Retryable:    cause.DeviceUnreachable,
		remote.Terminal:     cause.DeviceRefused,
	} {
		if got := cause.Of(remote.Errorf(kind, "x")).Code; got != want {
			t.Errorf("%v: %s, want %s", kind, got, want)
		}
	}
	if got := cause.Of(errors.New("plain")).Code; got != cause.Failed {
		t.Errorf("a plain error is %s", got)
	}
	if got := cause.Of(nil).Code; got != "" {
		t.Errorf("no error has no cause, got %s", got)
	}
}

// A sentence names neither a step of the engine nor a class of retry.
func TestSentencesAreInPlainWords(t *testing.T) {
	codes := []string{cause.ServedOtherCertificate, cause.EndpointNotObservable, cause.CredentialRejected, cause.DeviceUnreachable,
		cause.DeviceRateLimited, cause.DeviceRefused, cause.DeviceStateChanged, cause.DeviceIdentityChanged, cause.DeviceSharedByProfiles,
		cause.ApprovalMissing, cause.VersionExpired, cause.RolledBackByAdmin, cause.RollbackNotForDelivery, cause.RollbackPlacesChanged,
		cause.RollbackFailed, cause.Failed, cause.Parked,
		cause.DNSNotAuthoritative, cause.DNSUpdateRefused, cause.DNSKeyRejected, cause.DNSClockSkew, cause.DNSDelegationNeeded, cause.DNSAccountMissing}
	seen := map[string]string{}
	for _, code := range codes {
		for _, back := range []bool{false, true} {
			s := cause.Sentence(cause.Cause{Code: code, Evidence: map[string]any{"endpoint": "h:1"}}, back)
			if !strings.HasSuffix(s, ".") || strings.Contains(s, "retryable") || strings.Contains(s, "step ") || strings.Contains(s, "terminal") {
				t.Errorf("%s: %q", code, s)
			}
			if !back {
				if other, dup := seen[s]; dup {
					t.Errorf("%s and %s share a sentence", code, other)
				}
				seen[s] = code
			}
		}
	}
}

// The sentence of a missing delegation names the record to create, and says
// what the name points to today when it points somewhere else.
func TestDelegationSentenceNamesTheRecordToCreate(t *testing.T) {
	missing := cause.Sentence(cause.Cause{Code: cause.DNSDelegationNeeded, Evidence: map[string]any{"name": "_acme-challenge.a.example.org", "target": "x.auth.example.net"}}, false)
	if !strings.Contains(missing, "create the DNS record _acme-challenge.a.example.org CNAME x.auth.example.net") || strings.Contains(missing, "today") {
		t.Errorf("missing: %q", missing)
	}
	wrong := cause.Sentence(cause.Cause{Code: cause.DNSDelegationNeeded, Evidence: map[string]any{"name": "_acme-challenge.a.example.org", "target": "x.auth.example.net", "found": "y.other.net"}}, false)
	if !strings.Contains(wrong, "CNAME x.auth.example.net (today it points to y.other.net)") {
		t.Errorf("wrong: %q", wrong)
	}
}

// The causes the root updater writes into the update status have their own
// plain sentence, never the generic one.
func TestUpdaterCausesHaveTheirOwnPlainSentence(t *testing.T) {
	seen := map[string]string{}
	for _, code := range []string{"update_recovery_required", "update_forward_retrying", "update_switch_failed", "update_recovery_resolved", "update_recovery_aborted", "update_hold_stuck"} {
		s := cause.Sentence(cause.Cause{Code: code}, false)
		if !strings.HasSuffix(s, ".") || strings.HasPrefix(s, "The work failed") || strings.Contains(s, "retryable") || strings.Contains(s, "terminal") {
			t.Errorf("%s: %q", code, s)
		}
		if other, dup := seen[s]; dup {
			t.Errorf("%s and %s share a sentence", code, other)
		}
		seen[s] = code
	}
}
