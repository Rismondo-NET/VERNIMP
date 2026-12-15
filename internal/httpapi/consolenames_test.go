package httpapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConsoleAddressEditRejectsAmbiguousValues(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		`{"revision":"r","serverUrl":"https://console.lab.test","serverUrl":""}`,
		`{"revision":"r","selectedUrl":"","selectedUrl":"https://console.lab.test"}`,
		`{"revision":"r","revision":"r","selectedUrl":""}`,
		`{"revision":"r","serverUrl":"","server\u0055rl":""}`,
		`{"revision":"r","selectedUrl":"","serverUrl":""}`,
		`{"revision":"r","serverUrl":null}`,
		`{"revision":"r","serverUrl":[]}`,
		`{"revision":"r","serverURL":""}`,
		`{"revision":"r","selectedUrl":"","unknown":""}`,
		`{"revision":"r"}`,
		`{"selectedUrl":""}`,
		`{"revision":"","serverUrl":""}`,
		`{"revision":"r","serverUrl":""} {}`,
		`null`,
	} {
		c := &call{r: httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))}
		if _, _, err := (&Server{}).setConsoleAddress(c); !errors.Is(err, errBadRequest) {
			t.Errorf("expected a malformed address refusal for %s, got %v", body, err)
		}
	}
}

func TestConsoleAddressEditAcceptsExplicitClears(t *testing.T) {
	t.Parallel()
	for body, server := range map[string]bool{
		`{"revision":"r","serverUrl":""}`:   true,
		`{"selectedUrl":"","revision":"r"}`: false,
	} {
		c := &call{r: httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))}
		var edit consoleAddressEdit
		if err := decode(c, &edit); err != nil || edit.server != server || edit.revision != "r" || edit.selected != "" {
			t.Errorf("expected an explicit clear for %s, got %+v and %v", body, edit, err)
		}
	}
}
