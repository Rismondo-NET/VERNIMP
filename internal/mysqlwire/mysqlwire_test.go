package mysqlwire

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// answer lets a server that is signed in to send exactly these bytes.
func answer(t *testing.T, raw []byte, ask func(*Conn) error) error {
	t.Helper()
	client, server := net.Pipe()
	ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		var h [4]byte
		if _, err := io.ReadFull(server, h[:]); err == nil {
			_, _ = io.CopyN(io.Discard, server, int64(h[0])|int64(h[1])<<8)
			_, _ = server.Write(raw)
		}
	}()
	err := ask(&Conn{raw: client, rw: client, stop: func() bool { return true }})
	client.Close()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("reply did not finish")
	}
	return err
}

func frame(seq byte, p ...byte) []byte {
	return append([]byte{byte(len(p)), byte(len(p) >> 8), 0, seq}, p...)
}

func TestOnlyACompleteAnswerCounts(t *testing.T) {
	exec := func(c *Conn) error { return c.Exec("FLUSH LOCAL SSL") }
	good := []byte{0, 0, 0, 2, 0, 0, 0}
	for name, tc := range map[string]struct {
		raw  []byte
		fine bool
	}{
		"complete":          {frame(1, good...), true},
		"long numbers":      {frame(1, 0, 0xfc, 1, 1, 0xfd, 1, 1, 1, 2, 0, 0, 0), true},
		"with a text":       {frame(1, append(good, "done"...)...), true},
		"marker alone":      {frame(1, 0), false},
		"no warnings":       {frame(1, 0, 0, 0, 2, 0), false},
		"number cut":        {frame(1, 0, 0xfc, 1), false},
		"empty":             {frame(1), false},
		"other sequence":    {frame(2, good...), false},
		"sequence of ours":  {frame(0, good...), false},
		"another follows":   {frame(1, 0, 0, 0, 2|8, 0, 0, 0), false},
		"end marker":        {frame(1, 0xfe, 0, 0, 2, 0), false},
		"packet cut":        {frame(1, good...)[:8], false},
		"header cut":        {[]byte{7, 0}, false},
		"nothing":           {nil, false},
		"larger than 1 MiB": {[]byte{0xff, 0xff, 0xff, 1}, false},
		"no SQL state":      {frame(1, 0xff, 1, 2), false},
		"short SQL state":   {frame(1, 0xff, 1, 2, '#', 'H', 'Y', '0', '0'), false},
		"progress":          {frame(1, 0xff, 255, 255, '#', 'H', 'Y', '0', '0', '0'), false},
		"error cut":         {frame(1, 0xff, 1), false},
	} {
		err := answer(t, tc.raw, exec)
		if (err == nil) != tc.fine {
			t.Errorf("%s: %v", name, err)
		}
		// None of these is a refusal, so nobody may take it for one.
		var s *ServerError
		if errors.As(err, &s) {
			t.Errorf("%s counts as an answer: %v", name, err)
		}
	}
	var s *ServerError
	err := answer(t, frame(1, append([]byte{0xff, 0xea, 0x07}, "#HY000secret path"...)...), exec)
	if !errors.As(err, &s) || s.Code != 2026 || err.Error() != "server error 2026" {
		t.Errorf("refusal: %v", err)
	}
}

func TestOneRowIsReadExactly(t *testing.T) {
	column := append([]byte{3}, "def\x00\x00\x00\x01v\x00"...)
	end := []byte{0xfe, 0, 0, 2, 0}
	long := make([]byte, 300)
	for i := range long {
		long[i] = 'a'
	}
	build := func(packets ...[]byte) (raw []byte) {
		for i, p := range packets {
			raw = append(raw, frame(byte(i+1), p...)...)
		}
		return raw
	}
	row := append(append([]byte{0xfb, 0xfc}, binary.LittleEndian.AppendUint16(nil, 300)...), long...)
	for name, tc := range map[string]struct {
		raw  []byte
		want []string
	}{
		"null and a long value": {build([]byte{2}, column, column, end, row, end), []string{"", string(long)}},
		"empty values":          {build([]byte{2}, column, column, end, []byte{0, 0}, end), []string{"", ""}},
		"no row":                {build([]byte{2}, column, column, end, end), nil},
		"two rows":              {build([]byte{2}, column, column, end, []byte{0, 0}, []byte{0, 0}, end), nil},
		"one value missing":     {build([]byte{2}, column, column, end, []byte{0}, end), nil},
		"one value too many":    {build([]byte{2}, column, column, end, []byte{0, 0, 0}, end), nil},
		"value cut":             {build([]byte{2}, column, column, end, []byte{0, 5, 'a'}, end), nil},
		"empty row":             {build([]byte{2}, column, column, end, nil, end), nil},
		"other columns":         {build([]byte{1}, column, end, []byte{0}, end), nil},
		"count with a tail":     {build([]byte{2, 0}, column, column, end, []byte{0, 0}, end), nil},
		"no column":             {build([]byte{2}, column, []byte{1}, end, []byte{0, 0}, end), nil},
		"rows never end":        {build([]byte{2}, column, column, end, []byte{0, 0}), nil},
		"OK instead of rows":    {build([]byte{0, 0, 0, 2, 0, 0, 0}), nil},
		"more results":          {build([]byte{2}, column, column, end, []byte{0, 0}, []byte{0xfe, 0, 0, 10, 0}), nil},
	} {
		var got []string
		err := answer(t, tc.raw, func(c *Conn) (err error) { got, err = c.Row("SELECT 1, 2", 2); return err })
		if (err == nil) != (tc.want != nil) || err == nil && !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}
