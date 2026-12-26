// Package mcp implements the JSON-only Streamable HTTP protocol used by VERNIMP.
// The HTTP API supplies authentication, the tool catalogue and tool execution.
package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"
)

const ProtocolVersion = "2025-06-18"

// Property is the subset of JSON Schema used by the tools.
type Property struct {
	Type        string   `json:"type"`
	Description string   `json:"description,omitempty"`
	MinLength   int      `json:"minLength,omitempty"`
	MaxLength   int      `json:"maxLength,omitempty"`
	Minimum     int      `json:"minimum,omitempty"`
	Enum        []string `json:"enum,omitempty"`
}

type InputSchema struct {
	Type                 string              `json:"type"`
	Properties           map[string]Property `json:"properties"`
	Required             []string            `json:"required,omitempty"`
	AdditionalProperties bool                `json:"additionalProperties"`
}

type Tool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema InputSchema `json:"inputSchema"`
}

// Arguments contains the values validated by the advertised input schema.
type Arguments map[string]any

func (a Arguments) String(key string) string {
	v, _ := a[key].(string)
	return v
}

func (a Arguments) Int(key string) int {
	v, _ := a[key].(int)
	return v
}

func (s InputSchema) arguments(raw json.RawMessage) (Arguments, error) {
	input := map[string]json.RawMessage{}
	if len(raw) != 0 && !object(raw, &input) {
		return nil, fmt.Errorf("arguments must be a JSON object")
	}
	for _, k := range s.Required {
		if _, ok := input[k]; !ok {
			return nil, fmt.Errorf("%s is required", k)
		}
	}
	out := make(Arguments, len(input))
	for key, raw := range input {
		property, known := s.Properties[key]
		if !known {
			return nil, fmt.Errorf("arguments contain an unknown property")
		}
		switch property.Type {
		case "string":
			var value *string
			if json.Unmarshal(raw, &value) != nil || value == nil || !property.validString(*value) {
				return nil, fmt.Errorf("%s must be a permitted string", key)
			}
			out[key] = *value
		case "integer":
			var value *int
			if json.Unmarshal(raw, &value) != nil || value == nil || *value < property.Minimum {
				return nil, fmt.Errorf("%s must be an integer of at least %d", key, property.Minimum)
			}
			out[key] = *value
		default:
			return nil, fmt.Errorf("unsupported argument type")
		}
	}
	return out, nil
}

func (p Property) validString(s string) bool {
	n := utf8.RuneCountInString(s)
	return n >= p.MinLength && (p.MaxLength == 0 || n <= p.MaxLength) &&
		(len(p.Enum) == 0 || slices.Contains(p.Enum, s))
}

type request struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type response struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content           []toolContent   `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	IsError           bool            `json:"isError,omitempty"`
}

func result(data json.RawMessage, failed bool) toolResult {
	return toolResult{[]toolContent{{"text", string(data)}}, data, failed}
}

func argumentError(message string) toolResult {
	data, _ := json.Marshal(map[string]string{"code": "invalid_arguments", "error": message})
	return result(data, true)
}

func object(raw json.RawMessage, into any) bool {
	b := bytes.TrimSpace(raw)
	return len(b) > 0 && b[0] == '{' && json.Unmarshal(b, into) == nil
}

func validID(raw json.RawMessage) bool {
	if len(raw) == 0 || raw[0] == '"' {
		return true
	}
	if raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9' {
		return !strings.ContainsAny(string(raw), ".eE")
	}
	return false
}

func send(w http.ResponseWriter, reply response) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

// Serve answers one authenticated request. The caller limits the request body.
// Every tool can be called, so that a client with an older list is told why it
// may not use one. The list shows only the tools that shown accepts.
// Invoking a tool returns a compact JSON object and whether the operation failed.
func Serve(w http.ResponseWriter, r *http.Request, version string, tools []Tool, shown func(string) bool,
	invoke func(string, Arguments) (json.RawMessage, bool)) {
	reply := response{Version: "2.0"}
	fail := func(code int, message string) {
		reply.Error = &rpcError{code, message}
		send(w, reply)
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = io.WriteString(w, `{"error":"could not read request body"}`)
		return
	}
	if !json.Valid(raw) {
		fail(-32700, "Parse error")
		return
	}
	var req request
	if !object(raw, &req) || req.Version != "2.0" || req.Method == "" || !validID(req.ID) {
		fail(-32600, "Invalid Request")
		return
	}
	reply.ID = req.ID
	if len(req.ID) == 0 {
		// Notifications always have an empty response. In particular a
		// notification can never silently invoke a state-changing tool.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if len(req.Params) > 0 && !object(req.Params, &map[string]json.RawMessage{}) {
		fail(-32602, "Params must be an object")
		return
	}
	switch req.Method {
	case "initialize":
		var init struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if !object(req.Params, &init) || init.ProtocolVersion == "" {
			fail(-32602, "protocolVersion is required")
			return
		}
		reply.Result = map[string]any{"protocolVersion": ProtocolVersion,
			"serverInfo":   map[string]string{"name": "VERNIMP", "version": version},
			"capabilities": map[string]any{"tools": map[string]any{}}}
	case "ping":
		reply.Result = map[string]any{}
	case "tools/list":
		list := []Tool{}
		for _, tool := range tools {
			if shown(tool.Name) {
				list = append(list, tool)
			}
		}
		reply.Result = map[string]any{"tools": list}
	case "tools/call":
		var call struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if !object(req.Params, &call) || call.Name == "" {
			fail(-32602, "Tool name is required")
			return
		}
		index := slices.IndexFunc(tools, func(t Tool) bool { return t.Name == call.Name })
		if index < 0 {
			fail(-32602, "Unknown tool")
			return
		}
		args, err := tools[index].InputSchema.arguments(call.Arguments)
		if err != nil {
			reply.Result = argumentError(err.Error())
		} else {
			data, failed := invoke(call.Name, args)
			reply.Result = result(data, failed)
		}
	default:
		fail(-32601, "Method not found")
		return
	}
	send(w, reply)
}
