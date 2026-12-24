package agent

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestAgentRequestLink(t *testing.T) {
	t.Parallel()
	status := Status{ConsoleURL: "https://console.example.test:8443/", Hostname: "srv-01.example.test"}
	if link, err := RequestURL(status); err != nil || link != "https://console.example.test:8443/#requests?host=srv-01.example.test" {
		t.Fatalf("unexpected request link %q %v", link, err)
	}
	for _, s := range []Status{
		{ConsoleURL: "https://console.example.test/#requests", Hostname: "host"},
		{ConsoleURL: "http://console.example.test", Hostname: "host"},
		{ConsoleURL: status.ConsoleURL, Hostname: "host&consumer=another"},
		{ConsoleURL: status.ConsoleURL},
		{Hostname: "host"},
	} {
		if link, err := RequestURL(s); err == nil || link != "" {
			t.Fatal("unsafe or missing selection hint produced a request link")
		}
	}
}

func TestRequestCodeFormatAndAlphabet(t *testing.T) {
	t.Parallel()
	if formatRequestCode("ABCDEFGHJK") != "ABCDE FGHJK" || formatRequestCode("ABCDEFGHJ1") != "" || formatRequestCode("") != "" {
		t.Fatal("request code display is not two groups of five, or shows an invalid code")
	}
	for _, code := range []string{"ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789AB"} {
		if !validRequestCode(code[:10]) {
			t.Fatalf("%q rejected", code[:10])
		}
	}
	for _, code := range []string{"ABCDEFGHIK", "ABCDEFGHOK", "ABCDEFGH0K", "ABCDEFGH1K", "abcdefghjk", "ABCDEFGHJ", "ABCDEFGHJKL", "ABCDE-FGHJ", " ABCDEFGHJ"} {
		if validRequestCode(code) {
			t.Fatalf("%q accepted", code)
		}
	}
	if requestCodeValue([]string{"ABCDEFGHJK", "ABCDEFGHJK"}) != "" || requestCodeValue(nil) != "" || requestCodeValue([]string{"ABCDEFGHJK"}) != "ABCDEFGHJK" {
		t.Fatal("only one well-formed header value is a code")
	}
}

func TestRequestCodeHolderKeepsTheFirstExpiry(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	var r requestCodes
	if !r.observe("ABCDEFGHJK", now) || r.observe("ABCDEFGHJK", now.Add(9*time.Minute)) {
		t.Fatal("a repeated code changed the holder")
	}
	if code, expires := r.current(now.Add(9 * time.Minute)); code != "ABCDEFGHJK" || !expires.Equal(now.Add(requestCodeLifetime)) {
		t.Fatalf("current = %q %v", code, expires)
	}
	if code, _ := r.current(now.Add(requestCodeLifetime)); code != "" {
		t.Fatal("expired code is still served")
	}
	if !r.observe("ABCDEFGHJK", now.Add(11*time.Minute)) {
		t.Fatal("a code offered again after expiry did not restart")
	}
	if !r.observe("", now.Add(12*time.Minute)) || r.observe("bad", now.Add(12*time.Minute)) {
		t.Fatal("an absent or invalid code must clear the holder once")
	}
	if code, _ := r.current(now.Add(12 * time.Minute)); code != "" {
		t.Fatal("cleared code is still served")
	}
	if got := requestCodeValidity(now.Add(90*time.Second), now); got != "Up to 2 minutes" {
		t.Fatal(got)
	}
	if got := requestCodeValidity(now.Add(time.Second), now); got != "Up to 1 minute" {
		t.Fatal(got)
	}
	if got := requestCodeValidity(now, now); got != "Expired" {
		t.Fatal(got)
	}
}

func TestLoopDropsCodesOnRefusalOrHold(t *testing.T) {
	t.Parallel()
	for _, status := range []int{401, 403, 409} {
		steps := []replyStep{
			{"poll", Reply{Status: 204, Mode: "inspect", RequestCode: "ABCDEFGHJK"}, 0},
			{"poll", Reply{Status: status, RequestCode: "23456789ZZ"}, 0},
		}
		l, _ := testLoop(t, steps...)
		for range 2 {
			if _, err := l.cycle(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		if code, _ := l.RequestCode(); code != "" {
			t.Fatalf("code still visible after HTTP %d", status)
		}
	}
}

func TestLoopHoldsTheRequestCodeOutsideStatus(t *testing.T) {
	t.Parallel()
	l, c := testLoop(t,
		replyStep{"poll", Reply{Status: 204, Mode: "inspect", RequestCode: "ABCDEFGHJK"}, 0},
		replyStep{"poll", Reply{Status: 503, RequestCode: "23456789ZZ"}, 0},
		replyStep{"poll", Reply{Status: 204, Mode: "inspect"}, 0},
	)
	if _, err := l.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if code, expires := l.RequestCode(); code != "ABCDEFGHJK" || !expires.Equal(c.Now().Add(requestCodeLifetime)) {
		t.Fatalf("request code = %q %v", code, expires)
	}
	if raw := string(l.Status().JSON()); strings.Contains(raw, "ABCDEFGHJK") || strings.Contains(raw, "request") {
		t.Fatalf("status exposes the request code: %s", raw)
	}
	if _, err := l.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if code, _ := l.RequestCode(); code != "ABCDEFGHJK" {
		t.Fatal("a failed poll replaced or dropped the code")
	}
	// A server from before request codes, or one whose code was used.
	if _, err := l.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if code, _ := l.RequestCode(); code != "" {
		t.Fatal("withdrawn code is still served")
	}
	if l.Status().Condition != "connected" {
		t.Fatal("polling without a request code is not a normal connection")
	}
}

func TestRequestHostNameIsTheEnrolledName(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]string{
		"srv-01.example.test":    "srv-01.example.test",
		"":                       "this host",
		"-bad":                   "this host",
		"a b":                    "this host",
		strings.Repeat("a", 254): "this host",
	} {
		if got := requestHostName(Status{Hostname: host}); got != want {
			t.Errorf("%q => %q, want %q", host, got, want)
		}
	}
}

// The agent cannot see a use of its code or a server restart. It keeps
// serving the code it holds until a poll answer brings another one or none;
// the next code then counts its own lifetime from that answer.
func TestLoopServesAUsedCodeUntilTheNextPollAnswer(t *testing.T) {
	t.Parallel()
	l, c := testLoop(t,
		replyStep{"poll", Reply{Status: 204, Mode: "inspect", RequestCode: "ABCDEFGHJK"}, 0},
		// The code was used in the console between polls: nothing reaches the agent.
		replyStep{"poll", Reply{Status: 204, Mode: "inspect", RequestCode: "23456789ZZ"}, 35 * time.Second},
		// The server restarted and issued a new code for the same host.
		replyStep{"poll", Reply{Status: 204, Mode: "inspect", RequestCode: "QRSTUVWXYZ"}, 35 * time.Second},
	)
	if _, err := l.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := c.Now()
	c.Advance(20 * time.Second)
	if code, expires := l.RequestCode(); code != "ABCDEFGHJK" || !expires.Equal(first.Add(requestCodeLifetime)) {
		t.Fatalf("before the next poll the held code is %q %v", code, expires)
	}
	for _, want := range []string{"23456789ZZ", "QRSTUVWXYZ"} {
		if _, err := l.cycle(context.Background()); err != nil {
			t.Fatal(err)
		}
		if code, expires := l.RequestCode(); code != want || !expires.Equal(c.Now().Add(requestCodeLifetime)) {
			t.Fatalf("after the poll the held code is %q %v, want %q", code, expires, want)
		}
	}
}
