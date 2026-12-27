package windowscrl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

// Read uses a single set of pinned answers and a total deadline for both
// responses. Never follow a redirect, even to another path on the same host.
func (s Source) Read(ctx context.Context, clk clock.Clock, guard *netguard.Guard, policy netguard.Policy, prev Checkpoint, accepted *LowerNumber) (*Snapshot, error) {
	if s.Review == "" || s.Base == "" || s.Signer == nil {
		return nil, errors.New("review the CA's list addresses")
	}
	ctx, cancel := clock.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	client := guard.Client(policy, netguard.Options{Timeout: 10 * time.Second, DisableKeepAlives: true})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer client.CloseIdleConnections()
	base, err := download(ctx, client, s.Base)
	if err != nil {
		return nil, fmt.Errorf("full list: %w", err)
	}
	snap, err := verifyBase(ctx, s.Signer, clk.Now(), base, prev, s.Base)
	var lower *LowerNumber
	if accepted != nil && errors.As(err, &lower) && *lower == *accepted {
		prev.Base = accepted.Publication
		snap, err = verifyBase(ctx, s.Signer, clk.Now(), base, prev, s.Base)
	}
	if err != nil || len(snap.Freshest) == 0 {
		return snap, err
	}
	// A CA signature authenticates the proposed URL. Only a separate
	// administrator review authorizes the network call, even on the first read.
	var proposed Source
	target := proposed.selectHTTP(snap.Freshest)
	if target == "" || target != s.Delta {
		// The dialog shows the unread delta. Only an attempted read
		// should start failure retries or open a read alert.
		return snap, nil
	}
	delta, err := download(ctx, client, target)
	if err == nil {
		var merged *Snapshot
		merged, err = snap.withDelta(ctx, s.Signer, clk.Now(), delta, target)
		if accepted != nil && errors.As(err, &lower) && *lower == *accepted {
			retry := *snap
			retry.Checkpoint.Delta = accepted.Publication
			merged, err = retry.withDelta(ctx, s.Signer, clk.Now(), delta, target)
		}
		if err == nil {
			return merged, nil
		}
	}
	return snap, fmt.Errorf("delta list: %w", err)
}

func download(ctx context.Context, client *http.Client, address string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil || req.URL.Scheme != "http" || req.URL.User != nil || req.URL.RawQuery != "" || req.URL.Fragment != "" {
		return nil, errors.New("check the HTTP list address in the issued certificate")
	}
	req.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(req)
	if err != nil {
		if errors.Is(err, netguard.ErrRefused) {
			return nil, errors.New("check the allowed addresses for this CA's environment")
		}
		return nil, errors.New("check that the server can reach the list address")
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return nil, fmt.Errorf("HTTP %d redirect. Serve the file directly at the reviewed address", response.StatusCode)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d. Check the file path and read permissions on the publication server", response.StatusCode)
	}
	large := errors.New("the response exceeds 16 MiB. Check the file and publication size")
	if response.ContentLength > MaxBytes {
		return nil, large
	}
	der, err := io.ReadAll(io.LimitReader(response.Body, MaxBytes+1))
	if len(der) > MaxBytes {
		return nil, large
	}
	if err != nil || len(der) == 0 {
		return nil, errors.New("the file was empty or incomplete. Copy it again from the CA")
	}
	return der, nil
}
