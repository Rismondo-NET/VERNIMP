package agent

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/unix"
)

// The service mirrors the current request code into this root-only file
// (mode 0600 in the 0700 state directory) so that the root CLI can show it.
// The unit's ProtectSystem=strict leaves /run read-only, so the file lives in
// the state directory. The service removes it when the server stops offering
// the code, when it expires, and when the service starts or stops.
const linuxRequestCodeFile = "request-code.json"

type linuxRequestCode struct {
	Code    string    `json:"code"`
	Expires time.Time `json:"expires"`
}

type linuxRequestCodeStore struct {
	path    string
	log     func(string)
	codes   requestCodes
	written linuxRequestCode
	failed  bool
}

// observe never fails the poll. A host that cannot keep the file still
// renews, delivers and offers the browser link.
func (s *linuxRequestCodeStore) observe(reply Reply, now time.Time) {
	s.codes.observePoll(reply, now)
	code, expires := s.codes.current(now)
	next := linuxRequestCode{Code: code, Expires: expires}
	if next.Code == s.written.Code && next.Expires.Equal(s.written.Expires) && !s.failed {
		return
	}
	var err error
	if next.Code == "" {
		err = linuxRemove(s.path)
	} else {
		err = linuxWriteJSON(s.path, next)
	}
	s.record(err)
	if err == nil {
		s.written = next
	}
}

// clear removes any code a previous run left behind.
func (s *linuxRequestCodeStore) clear() {
	err := linuxRemove(s.path)
	s.record(err)
	if err == nil {
		s.written = linuxRequestCode{}
	}
}

func (s *linuxRequestCodeStore) record(err error) {
	if err != nil && !s.failed && s.log != nil {
		s.log("request_code_unavailable")
	}
	s.failed = err != nil
}

// linuxReadRequestCode returns the service's current code, or nothing if no
// valid, unexpired code is held. Errors are never shown: the link still works.
func linuxReadRequestCode(path string, now time.Time) (string, time.Time) {
	var held linuxRequestCode
	if linuxLoadJSON(path, &held) != nil || !validRequestCode(held.Code) ||
		!now.Before(held.Expires) || held.Expires.Sub(now) > requestCodeLifetime {
		return "", time.Time{}
	}
	return held.Code, held.Expires
}

// linuxTerminal reports whether the output is an interactive terminal. A
// redirected or piped output never receives the request code.
func linuxTerminal(out io.Writer) bool {
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

var errLinuxRequestUsage = errors.New("usage: vernimp-agent request [--submit [--destination auto|nginx|tomcat|openclaw|files]]")

var errLinuxWorkerUnreachable = errors.New("could not reach the worker server. Check sudo vernimp-agent status and retry. Sending the same request again does not create a second one")

type linuxRequestOptions struct {
	submit      bool
	destination string
}

func linuxParseRequest(args []string) (linuxRequestOptions, error) {
	var o linuxRequestOptions
	flags := linuxFlags("request")
	flags.BoolVar(&o.submit, "submit", false, "send the request from this host without a browser")
	flags.StringVar(&o.destination, "destination", "auto", "where the certificate goes")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return o, errLinuxRequestUsage
	}
	destinationSet := false
	flags.Visit(func(f *flag.Flag) { destinationSet = destinationSet || f.Name == "destination" })
	if destinationSet && !o.submit {
		return o, errLinuxRequestUsage
	}
	switch o.destination {
	case "auto", "nginx", "tomcat", "openclaw", "files":
	default:
		return o, errors.New("unknown destination. Use auto, nginx, tomcat, openclaw or files")
	}
	return o, nil
}

type linuxRequestDeps struct {
	terminal bool
	code     func(time.Time) (string, time.Time)
	submit   func(ctx context.Context, destination string) (linuxResponse, error)
}

func linuxRequest(ctx context.Context, c clock.Clock, status Status, args []string, out io.Writer, deps linuxRequestDeps) error {
	opts, err := linuxParseRequest(args)
	if err != nil {
		return err
	}
	link, linkErr := RequestURL(status)
	host := requestHostName(status)
	if opts.submit {
		r, err := deps.submit(ctx, opts.destination)
		if err != nil {
			return err
		}
		return linuxSubmitOutcome(out, r, link, host)
	}
	if linkErr != nil {
		return errors.New(linkErr.Error() + ". To send the request from this host without a browser, run sudo vernimp-agent request --submit")
	}
	if !deps.terminal {
		// Unchanged for scripts: the link only, never the code.
		_, err := fmt.Fprintln(out, link)
		return err
	}
	var b strings.Builder
	b.WriteString("Request a certificate for " + host + "\n\nOpen this link in a browser on any computer:\n" + link + "\n")
	now := c.Now()
	if code, expires := deps.code(now); code != "" {
		// The service mirrors only what the server offered on its latest
		// successful poll. The code can be used up, or dropped by a server
		// restart, before the next poll tells the service, so this file can
		// still show it. A refusal sends people back here only after that poll.
		fmt.Fprintf(&b, "\nRequest code: %s\n", formatRequestCode(code))
		fmt.Fprintf(&b, "Enter it when VERNIMP asks for it, and check that VERNIMP shows %s. It works once, for %s. If you’re signed in to VERNIMP, you don’t need it.\n",
			host, strings.ToLower(requestCodeValidity(expires, now)))
		b.WriteString("If VERNIMP refuses the code, it may already be used. The agent receives the current code at its next contact with the server, usually within a minute (an estimate; longer while it runs an operation). Wait that long, then run this command again for the current code.\n")
	} else {
		b.WriteString("\nNo request code is available right now. Sign in to VERNIMP after opening the link, or send the request from this host.\n")
	}
	b.WriteString("\nTo send the request from this host without a browser, run: sudo vernimp-agent request --submit\n")
	b.WriteString("\n" + requestDecision + " " + requestNoStatus + "\n")
	_, err = io.WriteString(out, b.String())
	return err
}

func linuxSubmitOutcome(out io.Writer, r linuxResponse, link, host string) error {
	switch status := r.status; {
	case status == http.StatusAccepted:
		_, err := fmt.Fprintf(out, "Certificate request sent for %s. %s If the same request was already waiting, it was kept.\n%s\n",
			host, requestDecision, requestNoStatus)
		return err
	case status == http.StatusBadRequest:
		return errors.New("the server refused the request as invalid. Check the --destination value")
	case status == http.StatusUnauthorized:
		return errors.New("the server did not accept this host's identity. Check the host in the console and run sudo vernimp-agent status")
	case status == http.StatusForbidden:
		return errors.New("the server does not accept certificate requests from this host. Ask a VERNIMP administrator to check the request policy and this host")
	case status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented:
		if link == "" {
			return errors.New("this VERNIMP server does not accept certificate requests from the agent. Update the server, or ask an administrator to request the certificate in the console")
		}
		return errors.New("this VERNIMP server does not accept certificate requests from the agent. Update the server, or request in a browser: " + link)
	case status == http.StatusConflict:
		// The server answers 409 when a request for another destination is
		// still waiting, when the chosen destination is not offered for this
		// host now, or when this host's state does not allow requests.
		return errors.New("the server did not add this request: a request for " + host + " with another destination may already be waiting for review, this destination may not be offered for " + host + " now, or the host's state does not allow requests right now. Ask a VERNIMP administrator before sending another. Sending again does not replace a waiting request")
	case status == http.StatusTooManyRequests:
		return fmt.Errorf("too many requests. Retry after %d seconds", max(1, linuxReply(r, nil).RetryAfter))
	case status >= 500:
		return fmt.Errorf("the worker server could not take the request (HTTP %d). Retry later. Sending the same request again does not create a second one", status)
	default:
		return fmt.Errorf("unexpected answer from the worker server (HTTP %d)", status)
	}
}

// submitRequest asks for a certificate with this host's enrolled identity.
// mTLS is the proof, so no request code is sent.
func (t *linuxTransport) submitRequest(ctx context.Context, destination string) (linuxResponse, error) {
	ctx, cancel := clock.WithTimeout(ctx, requestBudget)
	defer cancel()
	r, err := t.request(ctx, http.MethodPost, "certificate-requests", map[string]string{"destination": destination}, nil, 0)
	if err != nil {
		return linuxResponse{}, errLinuxWorkerUnreachable
	}
	return r, nil
}

// linuxSubmitEnrolled reads the identity without changing any state. The
// running service keeps polling with the same identity.
func linuxSubmitEnrolled(ctx context.Context, c clock.Clock, config linuxConfig, state, rootPath, destination string) (linuxResponse, error) {
	key, id, err := linuxLoadIdentity(state)
	if errors.Is(err, os.ErrNotExist) {
		return linuxResponse{}, errors.New("this host is not enrolled. Run sudo vernimp-agent enroll first")
	}
	if err != nil {
		return linuxResponse{}, err
	}
	if len(id.Certificate) == 0 {
		return linuxResponse{}, errors.New("this host's enrollment is still pending. Confirm the host in the console, then retry")
	}
	if !c.Now().Before(id.Expiry) {
		return linuxResponse{}, errors.New("this host's identity expired. Review enrollment in the console")
	}
	root, err := linuxReadPrivate(rootPath, 16<<10)
	if err != nil {
		return linuxResponse{}, err
	}
	t, err := openLinuxTransport(ctx, c, config, state, root, key, id)
	if err != nil {
		return linuxResponse{}, err
	}
	defer t.client.CloseIdleConnections()
	return t.submitRequest(ctx, destination)
}

func linuxRequestCodePath(state string) string { return filepath.Join(state, linuxRequestCodeFile) }
