package sshfiles

import (
	"encoding/binary"
	"io"

	"golang.org/x/crypto/ssh"
)

const (
	maxFile = 256 << 10
	invalid = "invalid_response"
)

type stream struct {
	in     io.Reader
	out    io.Writer
	id     uint32
	broken bool
}

func u32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

func field(b []byte) []byte { return append(u32(uint32(len(b))), b...) }

// One outstanding request. A framing error poisons the entire channel.
func (s *stream) request(op, want byte, args ...[]byte) ([]byte, string) {
	if s.broken {
		return nil, "disconnected"
	}
	s.broken = true
	packet := []byte{0, 0, 0, 0, op}
	switch op {
	case 1:
	case 3:
		// SSH_FXP_OPEN has exactly one fixed encoding: READ, no attributes.
		if len(args) != 1 {
			return nil, invalid
		}
		args = append(args, u32(1), u32(0))
		fallthrough
	case 4, 5, 8, 16, 17:
		s.id++
		packet = binary.BigEndian.AppendUint32(packet, s.id)
	default:
		return nil, invalid
	}
	for _, a := range args {
		packet = append(packet, a...)
	}
	binary.BigEndian.PutUint32(packet, uint32(len(packet)-4))
	if _, e := s.out.Write(packet); e != nil {
		return nil, "disconnected"
	}
	if _, e := io.ReadFull(s.in, packet[:4]); e != nil {
		return nil, "disconnected"
	}
	n := binary.BigEndian.Uint32(packet)
	if n < 5 || n > 65536 {
		return nil, invalid
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(s.in, b); e != nil {
		clear(b)
		return nil, "disconnected"
	}
	id := binary.BigEndian.Uint32(b[1:])
	if op == 1 {
		if b[0] != 2 || id != 3 {
			return nil, invalid
		}
	} else if id != s.id {
		return nil, invalid
	}
	if b[0] == 101 && len(b) >= 9 {
		s.broken = false
		switch binary.BigEndian.Uint32(b[5:]) {
		case 0:
			if want == 101 {
				return nil, ""
			}
		case 1:
			return nil, "eof"
		case 2:
			return nil, "missing"
		case 3:
			return nil, "permission_denied"
		}
		return nil, "read_failed"
	}
	if b[0] != want {
		return nil, invalid
	}
	s.broken = false
	return b[5:], ""
}

func attrs(b []byte) (uint64, string) {
	if len(b) < 4 {
		return 0, invalid
	}
	flags := binary.BigEndian.Uint32(b)
	if flags&5 != 5 {
		return 0, "not_regular"
	}
	off := 12
	if flags&2 != 0 {
		off += 8
	}
	if len(b) < off+4 || flags&8 != 0 && len(b) < off+12 {
		return 0, invalid
	}
	if binary.BigEndian.Uint32(b[off:])&0170000 != 0100000 {
		return 0, "not_regular"
	}
	size := binary.BigEndian.Uint64(b[4:])
	if size > maxFile {
		return 0, "too_large"
	}
	return size, ""
}

func (s *stream) read(p string) (result Result) {
	fail := func(code string) Result { return Result{Outcome: code} }
	if !ValidPath(p) {
		return fail("refused_path")
	}
	b, code := s.request(16, 104, field([]byte(p)))
	if code != "" {
		return fail(code)
	}
	var name struct {
		Count      uint32
		Path, Long string
		Attrs      []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(b, &name) != nil || name.Count != 1 {
		return fail(invalid)
	}
	if !ValidPath(name.Path) {
		return fail("refused_path")
	}
	file := field([]byte(name.Path))
	b, code = s.request(17, 105, file)
	if code != "" {
		return fail(code)
	}
	size, code := attrs(b)
	if code != "" {
		return fail(code)
	}
	handle, code := s.request(3, 102, file)
	if code != "" {
		return fail(code)
	}
	if len(handle) < 4 || len(handle) > 260 || int(binary.BigEndian.Uint32(handle)) != len(handle)-4 {
		return fail(invalid)
	}
	defer func() {
		if _, status := s.request(4, 101, handle); status != "" && result.Outcome == "observed" {
			result = fail(status)
		}
	}()
	b, code = s.request(8, 105, handle)
	if code != "" {
		return fail(code)
	}
	actual, code := attrs(b)
	if code != "" {
		return fail(code)
	}
	if actual != size {
		return fail("changed")
	}
	data := make([]byte, 0, size)
	defer clear(data[:cap(data)])
	for range 64 {
		count := min(32768, int(size)-len(data)+1)
		b, code = s.request(5, 103, handle, binary.BigEndian.AppendUint64(nil, uint64(len(data))), u32(uint32(count)))
		if code == "eof" {
			if len(data) != int(size) {
				return fail("changed")
			}
			return parse(data)
		}
		if code != "" {
			return fail(code)
		}
		if len(b) <= 4 || len(b) > count+4 || int(binary.BigEndian.Uint32(b)) != len(b)-4 {
			clear(b)
			return fail(invalid)
		}
		if len(data)+len(b)-4 > int(size) {
			clear(b)
			return fail("changed")
		}
		data = append(data, b[4:]...)
		clear(b)
	}
	return fail(invalid)
}
