package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type readBindingTransport func(workerchan.Operation) (json.RawMessage, error)

func (f readBindingTransport) Call(_ context.Context, _ string, op workerchan.Operation) (json.RawMessage, error) {
	return f(op)
}

func (readBindingTransport) OutboundHost(context.Context, string) (workerchan.Host, error) {
	return workerchan.Host{}, errors.New("unexpected host lookup")
}

func TestReadBackDistinguishesEmptyAndInvalidSelections(t *testing.T) {
	t.Parallel()
	binding := adapters.Binding{Kind: "rdp_listener"}
	key := binding.Key()
	fp := strings.Repeat("a", 64)
	for _, tt := range []struct {
		name, raw, fingerprint string
		empty, invalid         bool
	}{
		{name: "empty", raw: `{"fingerprint":""}`, empty: true},
		{name: "selected", raw: `{"fingerprint":"` + fp + `"}`, fingerprint: fp},
		{name: "null", raw: `{"fingerprint":null}`, invalid: true},
		{name: "invalid fingerprint type", raw: `{"fingerprint":42}`, invalid: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target := adapters.Target{ConnectionID: "connection", External: readBindingTransport(func(op workerchan.Operation) (json.RawMessage, error) {
				if op.Kind != workerchan.ReadBinding {
					t.Fatalf("unexpected operation: %v", op)
				}
				return json.RawMessage(tt.raw), nil
			})}
			st, err := New().ReadBack(t.Context(), target, "", []adapters.Binding{binding})
			if (err != nil) != tt.invalid || st.EmptySelections[key] != tt.empty || st.Fingerprints[key] != tt.fingerprint ||
				st.Selects(key, tt.fingerprint) != !tt.invalid {
				t.Fatalf("read-back: %#v, %v", st, err)
			}
		})
	}
}

func TestReadBackReturnsErrorAfterAnEmptySelection(t *testing.T) {
	t.Parallel()
	first := adapters.Binding{Kind: "rdp_listener"}
	second := adapters.Binding{Kind: "rdgw"}
	failed := errors.New("binding read failed")
	target := adapters.Target{ConnectionID: "connection", External: readBindingTransport(func(op workerchan.Operation) (json.RawMessage, error) {
		if op.Binding.Kind == first.Kind {
			return json.RawMessage(`{"fingerprint":""}`), nil
		}
		return nil, failed
	})}
	st, err := New().ReadBack(t.Context(), target, "", []adapters.Binding{first, second})
	if !errors.Is(err, failed) || !st.EmptySelections[first.Key()] || st.EmptySelections[second.Key()] || st.Selects(second.Key(), "") {
		t.Fatalf("read-back: %#v, %v", st, err)
	}
}
