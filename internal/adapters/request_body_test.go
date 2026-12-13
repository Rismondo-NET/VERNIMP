package adapters

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"testing"
)

func TestSensitiveRequestBodyClearsOwnedBufferOnClose(t *testing.T) {
	payload := []byte{1, 2, 3}
	body := NewSensitiveRequestBody(payload)
	before, err := io.ReadAll(body)
	if err != nil || !bytes.Equal(before, payload) {
		t.Fatal("request body did not preserve the bytes to send")
	}
	for range 2 {
		if err := body.Close(); err != nil || !bytes.Equal(payload, []byte{0, 0, 0}) {
			t.Fatal("closing the request body did not clear the owned buffer")
		}
	}
	if _, err := body.Read(make([]byte, 1)); !errors.Is(err, http.ErrBodyReadAfterClose) {
		t.Fatalf("the closed request body still allows reads: %v", err)
	}
}
