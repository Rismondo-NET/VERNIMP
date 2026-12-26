package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRPCIDTypes(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		valid    bool
	}{
		{"string", `"client-17"`, true},
		{"negative integer", "-42", true},
		{"integer beyond float64 precision", "9007199254740993", true},
		{"null", "null", false},
		{"fraction", "1.5", false},
		{"exponent", "1e2", false},
		{"boolean", "true", false},
		{"object", "{}", false},
		{"array", "[]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/mcp",
				strings.NewReader(`{"jsonrpc":"2.0","method":"ping","id":`+tc.id+`}`))
			Serve(rec, req, "test", nil, nil, func(string, Arguments) (json.RawMessage, bool) {
				t.Fatal("ping invoked a tool")
				return nil, false
			})
			var reply response
			if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("invalid JSON-RPC response: status %d, error %v", rec.Code, err)
			}
			if tc.valid && (string(reply.ID) != tc.id || reply.Error != nil || reply.Result == nil) {
				t.Fatal("the response did not echo the original ID")
			}
			if !tc.valid && (string(reply.ID) != "null" || reply.Error == nil || reply.Error.Code != -32600) {
				t.Fatal("an invalid ID did not return Invalid Request with a null ID")
			}
		})
	}
}

func TestRPCNotificationsDoNotInvokeTools(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"write","arguments":{}}}`,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		Serve(rec, req, "test", []Tool{{Name: "write"}}, nil, func(string, Arguments) (json.RawMessage, bool) {
			t.Fatal("a notification invoked a tool")
			return nil, false
		})
		if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
			t.Errorf("notification response: status %d, %d bytes", rec.Code, rec.Body.Len())
		}
	}
}
