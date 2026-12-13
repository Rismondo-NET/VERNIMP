package adapters

import (
	"bytes"
	"io"
	"net/http"
	"sync"
)

// NewSensitiveRequestBody takes ownership of payload and zeros it on Close.
// The caller must close it on every exit. The transport may read or close it
// asynchronously after Do returns, so Close serializes with both operations.
func NewSensitiveRequestBody(payload []byte) io.ReadCloser {
	return &sensitiveRequestBody{data: payload, reader: bytes.NewReader(payload)}
}

type sensitiveRequestBody struct {
	mu     sync.Mutex
	data   []byte
	reader *bytes.Reader
}

func (b *sensitiveRequestBody) Read(dst []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.reader == nil {
		return 0, http.ErrBodyReadAfterClose
	}
	return b.reader.Read(dst)
}

func (b *sensitiveRequestBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.data)
	b.data, b.reader = nil, nil
	return nil
}
