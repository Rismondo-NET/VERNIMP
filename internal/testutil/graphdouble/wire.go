package graphdouble

import (
	"encoding/json"
	"net/http"
)

// Microsoft Learn's replacement script supplies a base64 PFX in the key
// object's value and a password in a separate object's value. Keep this
// independent of the production adapter's Go types.
func certificateFields(body []byte) (encoded, password string, ok bool) {
	var doc map[string]map[string]map[string]string
	if json.Unmarshal(body, &doc) != nil || len(doc) != 1 {
		return "", "", false
	}
	publishing := doc["onPremisesPublishing"]
	key := publishing["verifiedCustomDomainKeyCredential"]
	pass := publishing["verifiedCustomDomainPasswordCredential"]
	if len(publishing) != 2 || len(key) != 2 || key["type"] != "X509CertAndPassword" || len(pass) != 1 || key["value"] == "" || pass["value"] == "" {
		return "", "", false
	}
	return key["value"], pass["value"], true
}

func graphError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	jsonResponse(w, map[string]any{"error": map[string]any{
		"code": code, "message": message, "innerError": map[string]string{"request-id": testID(200)},
	}})
}

func tokenError(w http.ResponseWriter, code string, aadsts int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	jsonResponse(w, map[string]any{"error": code, "error_codes": []int{aadsts}, "trace_id": testID(201)})
}
