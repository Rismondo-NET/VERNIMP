// Package vault holds the Secret type and envelope encryption of secrets.
package vault

import (
	"errors"
	"fmt"
	"log/slog"
	"reflect"
)

// ErrSecretSerialised is returned whenever something tries to serialise a Secret.
var ErrSecretSerialised = errors.New("vault: a Secret cannot be serialised")

// Secret wraps sensitive bytes (keys, tokens, passwords). It prints as
// "[redacted]", refuses JSON, text and binary marshalling, and is rejected by
// the logger and the audit writer. The only way to the bytes is Reveal.
// Explicit reflection into Secret internals is outside this guarantee.
// fmt bypasses Format on unexported fields and may dereference a pointer
// while printing a bad-verb diagnostic. Keep the slice behind two pointers.
type Secret struct {
	_ [0]func()
	p *secretBytes
}

type secretBytes struct{ b *[]byte }

// NewSecret copies b into a Secret.
func NewSecret(b []byte) Secret {
	c := make([]byte, len(b))
	copy(c, b)
	return Secret{p: &secretBytes{b: &c}}
}

// SecretString is NewSecret([]byte(s)).
func SecretString(s string) Secret { return NewSecret([]byte(s)) }

// Reveal returns the secret bytes. Call sites are the audit surface for leaks.
func (s Secret) Reveal() []byte {
	if s.p == nil {
		return nil
	}
	return *s.p.b
}

// Len returns the secret length.
func (s Secret) Len() int { return len(s.Reveal()) }

// IsZero reports whether the secret holds nothing.
func (s Secret) IsZero() bool { return s.Len() == 0 }

// Zero overwrites the secret bytes.
func (s *Secret) Zero() {
	if s.p != nil {
		clear(*s.p.b)
		*s.p.b = nil
		s.p = nil
	}
}

// String implements fmt.Stringer.
func (Secret) String() string { return "[redacted]" }

// GoString implements fmt.GoStringer.
func (Secret) GoString() string { return "vault.Secret([redacted])" }

// Format implements fmt.Formatter so that every verb prints the redaction.
func (Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("[redacted]")) }

// LogValue implements slog.LogValuer.
func (Secret) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// MarshalJSON refuses.
func (Secret) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialised }

// UnmarshalJSON refuses.
func (*Secret) UnmarshalJSON([]byte) error { return ErrSecretSerialised }

// MarshalText refuses.
func (Secret) MarshalText() ([]byte, error) { return nil, ErrSecretSerialised }

// UnmarshalText refuses.
func (*Secret) UnmarshalText([]byte) error { return ErrSecretSerialised }

// MarshalBinary refuses.
func (Secret) MarshalBinary() ([]byte, error) { return nil, ErrSecretSerialised }

// GobEncode refuses.
func (Secret) GobEncode() ([]byte, error) { return nil, ErrSecretSerialised }

// ContainsSecret reports whether v is, or contains, a Secret: through pointers,
// interfaces, slices, arrays, maps, struct fields (exported or not) and slog
// values. Used by the logger and the audit writer to reject values.
func ContainsSecret(v any) bool { return containsSecret(reflect.ValueOf(v), 0) }

var (
	secretType    = reflect.TypeOf(Secret{})
	slogValueType = reflect.TypeOf(slog.Value{})
)

// maxDepth bounds the walk and so also ends cyclic structures.
const maxDepth = 10

func containsSecret(v reflect.Value, depth int) bool {
	if !v.IsValid() || depth > maxDepth {
		return false
	}
	if v.Type() == secretType {
		return true
	}
	if v.Type() == slogValueType && v.CanInterface() {
		sv := v.Interface().(slog.Value)
		if sv.Kind() == slog.KindGroup {
			for _, a := range sv.Group() {
				if containsSecret(reflect.ValueOf(a.Value), depth+1) {
					return true
				}
			}
			return false
		}
		return containsSecret(reflect.ValueOf(sv.Any()), depth+1)
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return false
		}
		return containsSecret(v.Elem(), depth+1)
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return false
		}
		for i := 0; i < v.Len(); i++ {
			if containsSecret(v.Index(i), depth+1) {
				return true
			}
		}
	case reflect.Map:
		it := v.MapRange()
		for it.Next() {
			if containsSecret(it.Key(), depth+1) || containsSecret(it.Value(), depth+1) {
				return true
			}
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if containsSecret(v.Field(i), depth+1) {
				return true
			}
		}
	}
	return false
}
