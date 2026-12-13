package truenasdouble

import (
	"bytes"
	"encoding/json"
	"github.com/coder/websocket"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
)

// Validate JSON-RPC framing independently, then share the simulated
// appliance storage and strict write payload checks with REST.
func (d *Double) socket(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		w.WriteHeader(400)
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(1 << 20)
	for request := 1; ; request++ {
		typ, raw, err := ws.Read(r.Context())
		var q struct {
			JSONRPC string
			ID      int
			Method  string
			Params  []json.RawMessage
		}
		if err != nil || typ != websocket.MessageText || json.Unmarshal(raw, &q) != nil || q.JSONRPC != "2.0" || q.ID != request || q.Params == nil {
			return
		}
		d.mu.Lock()
		f := d.faults
		d.mu.Unlock()
		out := httptest.NewRecorder()
		var lost bool
		if request == 1 {
			var token string
			if q.Method != "auth.login_with_api_key" || len(q.Params) != 1 || json.Unmarshal(q.Params[0], &token) != nil {
				return
			}
			respond(out, 200, token == d.Credential)
		} else {
			var body []byte
			if len(q.Params) == 1 {
				body = q.Params[0]
			}
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
			switch q.Method {
			case "system.host_id", "system.general.config":
				if len(q.Params) != 0 {
					return
				}
				d.read()
				if q.Method == "system.host_id" {
					respond(out, 200, d.HostID)
				} else {
					respond(out, 200, d.general())
				}
			case "certificate.query":
				if len(q.Params) != 2 || string(q.Params[0]) != "[]" || string(q.Params[1]) != `{"select":["id","name","certificate"]}` {
					return
				}
				d.read()
				respond(out, 200, d.certificateRows())
			case "core.get_jobs":
				if len(q.Params) != 2 || string(q.Params[1]) != `{"select":["id","method","state"]}` {
					return
				}
				filter := string(q.Params[0])
				if filter == `[["method","=","certificate.create"]]` {
					req.URL.RawQuery = "method=certificate.create"
				} else {
					prefix := `[["id","=",`
					id, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filter, prefix), "]]"))
					if err != nil || id <= 0 || filter != prefix+strconv.Itoa(id)+"]]" {
						return
					}
					req.URL.RawQuery = "id=" + strconv.Itoa(id)
				}
				d.getJobs(out, req)
			case "certificate.create":
				d.importCertificate(out, req)
				lost = f.LostImport
			case "system.general.update":
				d.selectCertificate(out, req)
				lost = f.LostSelection
			case "system.general.ui_restart":
				d.restart(out, req)
				lost = f.LostRestart
			default:
				return
			}
		}
		if out.Code != 200 || lost {
			return
		}
		response, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": json.RawMessage(out.Body.Bytes())})
		if err != nil || ws.Write(r.Context(), websocket.MessageText, response) != nil {
			return
		}
	}
}
