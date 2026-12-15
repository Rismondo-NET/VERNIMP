package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestConsoleCauseBundleUsesStaticScriptHeaders(t *testing.T) {
	t.Parallel()
	s := &Server{AllowedHosts: []string{"console.example.test"}, Static: fstest.MapFS{
		"causes.js":       {Data: []byte("/* ordinary script */"), ModTime: causeBundleModified},
		"causes/decoy.js": {Data: []byte("/* not embedded */")},
		"cause-labels.js": {Data: []byte("/* not embedded either */")},
	}}
	handler := s.Handler()
	request := func(method, path string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(method, "https://console.example.test"+path, nil))
		return w
	}
	ordinary := request(http.MethodGet, "/causes.js")
	bundle := request(http.MethodGet, "/cause-labels.js")
	if ordinary.Code != 200 || bundle.Code != 200 || bundle.Body.String() != string(causeBundle) || bundle.Body.Len() == 0 {
		t.Fatalf("ordinary script status %d, bundle status %d, bundle bytes %d", ordinary.Code, bundle.Code, bundle.Body.Len())
	}
	if ordinary.Header().Get("Last-Modified") == "" {
		t.Fatal("the test executable's modification time was not available")
	}
	for _, name := range []string{"Content-Type", "Content-Security-Policy", "X-Content-Type-Options", "Cache-Control", "Last-Modified", "ETag", "Expires", "Pragma"} {
		if got, want := bundle.Header().Get(name), ordinary.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if head := request(http.MethodHead, "/cause-labels.js"); head.Code != 200 || head.Body.Len() != 0 {
		t.Errorf("HEAD bundle: status %d, body size %d", head.Code, head.Body.Len())
	}
	if listing := request(http.MethodGet, "/causes/"); listing.Code != 404 {
		t.Errorf("listing status %d, want 404", listing.Code)
	}
}
