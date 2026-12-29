// Package sshfixture serves one scripted SSH session on a test listener.
package sshfixture

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

func Signer(t *testing.T) ssh.Signer {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func u32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

func field(b []byte) []byte { return append(u32(uint32(len(b))), b...) }

type Peer struct {
	T              *testing.T
	Scenario       string
	Data           []byte
	MaxConnections int
	Auth           int
	Ops            []byte
}

// Serve answers until a client has signed in or tried to. A client that turns
// away at the host key may come back for each kind of key.
func (p *Peer) Serve(l net.Listener, hosts ...ssh.Signer) {
	limit := p.MaxConnections
	if limit == 0 {
		limit = 5
	}
	for range limit {
		if p.serve(l, hosts) {
			return
		}
	}
}

func (p *Peer) serve(l net.Listener, hosts []ssh.Signer) (done bool) {
	raw, err := l.Accept()
	if err != nil {
		return true
	}
	defer raw.Close()
	cfg := &ssh.ServerConfig{AuthLogCallback: func(ssh.ConnMetadata, string, error) { p.Auth++ }, PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		if p.Scenario == "login" {
			return nil, errors.New("CANARY")
		}
		return nil, nil
	}}
	if p.Scenario == "rekey" {
		cfg.RekeyThreshold = 1024
	}
	for _, host := range hosts {
		cfg.AddHostKey(host)
	}
	conn, channels, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return p.Auth > 0
	}
	done = true
	defer conn.Close()
	go func() {
		for request := range reqs {
			p.T.Errorf("unexpected global request %s", request.Type)
			request.Reply(false, nil)
		}
	}()
	for c := range channels {
		if c.ChannelType() != "session" {
			p.T.Error(c.ChannelType())
			return
		}
		ch, requests, err := c.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for r := range requests {
			if r.Type != "subsystem" || !bytes.Equal(r.Payload, field([]byte("sftp"))) {
				p.T.Errorf("unexpected request %s", r.Type)
				return
			}
			r.Reply(p.Scenario != "subsystem", nil)
			if p.Scenario == "subsystem" {
				return
			}
			p.respond(ch)
			ch.Close()
			for extra := range requests {
				p.T.Errorf("unexpected session request %s", extra.Type)
			}
			return
		}
	}
	return
}

func (p *Peer) respond(ch ssh.Channel) {
	for {
		var n uint32
		if binary.Read(ch, binary.BigEndian, &n) != nil || n < 5 || n > 65536 {
			return
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(ch, b); err != nil {
			return
		}
		p.Ops = append(p.Ops, b[0])
		id := binary.BigEndian.Uint32(b[1:])
		var kind byte
		var body []byte
		status := func(code uint32) {
			kind = 101
			body = bytes.Join([][]byte{u32(code), field([]byte("CANARY")), u32(0)}, nil)
		}
		switch b[0] {
		case 1:
			kind = 2
			if id != 3 {
				p.T.Error("version")
			}
		case 16:
			kind = 104
			target := "/archive/cert1.pem"
			switch p.Scenario {
			case "private":
				target = "/archive/privkey1.pem"
			case "wrong":
				id++
			case "large":
				ch.Write(u32(65537))
				return
			case "malformed":
				ch.Write(u32(3))
				return
			case "stall":
				io.Copy(io.Discard, ch)
				return
			}
			body = bytes.Join([][]byte{u32(1), field([]byte(target)), u32(0), u32(0)}, nil)
		case 17, 8:
			size := len(p.Data)
			mode := uint32(0100644)
			switch p.Scenario {
			case "missing":
				status(2)
			case "denied":
				status(3)
			case "directory":
				mode = 0040755
			case "fifo":
				mode = 0010644
			case "oversize":
				size = (256 << 10) + 1
			case "extra":
				size--
			case "short":
				size++
			case "growing":
				if b[0] == 8 {
					size++
				}
			}
			if kind != 101 {
				kind = 105
				body = bytes.Join([][]byte{u32(5), u32(0), u32(uint32(size)), u32(mode)}, nil)
			}
		case 3:
			if !bytes.Equal(b[5:], bytes.Join([][]byte{field([]byte("/archive/cert1.pem")), u32(1), u32(0)}, nil)) {
				p.T.Error("unexpected OPEN")
			}
			kind = 102
			body = field([]byte("h"))
		case 5:
			off := binary.BigEndian.Uint64(b[len(b)-12:])
			if p.Scenario == "disconnect" {
				return
			}
			if p.Scenario == "endless" {
				kind = 103
				body = field([]byte("a"))
			} else if off >= uint64(len(p.Data)) {
				status(1)
			} else {
				kind = 103
				body = field(p.Data[off:])
			}
		case 4:
			if p.Scenario == "rekey" {
				// The last answer asked for a new key exchange. Another one
				// could overtake it, so nothing but the exchange goes on.
				io.Copy(io.Discard, ch)
				return
			}
			status(0)
		default:
			p.T.Errorf("unexpected SFTP request %d", b[0])
			return
		}
		msg := append(append([]byte{kind}, u32(id)...), body...)
		if _, err := ch.Write(field(msg)); err != nil {
			return
		}
	}
}
