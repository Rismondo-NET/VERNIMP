package app

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The first frame supplies synthetic launcher configuration only. The actual
// protocol begins after it. A deployed writer must use trusted local config.
func launchTestFlip(t *testing.T, ctx context.Context, in splitExitInput, work splitFlipWork, accept splitProposal) (*splitReceipt, error) {
	t.Helper()
	exe, err := os.Executable()
	splitCheck(t, err)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSplitOriginalProcessExit$", "--", "private-writer")
	scratch := t.TempDir()
	cmd.Dir = scratch
	cmd.Env = []string{"TEMP=" + scratch, "TMP=" + scratch, "TMPDIR=" + scratch}
	input, err := cmd.StdinPipe()
	splitCheck(t, err)
	output, err := cmd.StdoutPipe()
	splitCheck(t, err)
	splitCheck(t, cmd.Start())
	in.Work = splitFlipWork{}
	if sendSplitFrame(input, in) != nil {
		_ = input.Close()
		_ = output.Close()
		_ = cmd.Wait()
		t.Fatal("writer setup failed")
	}
	var exit error
	receipt, err := exchangeFlip(ctx, work, accept, input, output, func() error {
		exit = cmd.Wait()
		return exit
	})
	if ctx.Err() != nil {
		t.Fatal("writer deadline")
	}
	if in.Scenario == "lostExit" {
		var status *exec.ExitError
		if !errors.As(exit, &status) || status.ExitCode() != 81 || err != errFlipUnknown || receipt != nil {
			t.Fatal("lost exit status was not enforced")
		}
	} else if err != nil || exit != nil || receipt == nil {
		t.Fatal("writer did not exit successfully")
	}
	return receipt, err
}

func serveTestFlip(t *testing.T) int {
	r := bufio.NewReaderSize(os.Stdin, splitFrameLimit)
	in, err := readSplitFrame[splitExitInput](r)
	if err != nil || in.Work != (splitFlipWork{}) || (in.Scenario != "exitAfter" && in.Scenario != "lostExit") {
		return 82
	}
	key, err := vault.Load(in.KeyFile, 1)
	if err != nil {
		return 83
	}
	defer key.Zero()
	keys := &keystore.Keystore{Vault: key, Clock: clock.NewFake(time.UnixMilli(in.NowMS))}
	a := splitBackupAttempt{path: in.Path, dir: in.Dir, keys: keys, ref: in.Ref.IntentRef}
	if a.serveFlip(t.Context(), in.Ref, r, os.Stdout) != nil {
		return 84
	}
	if in.Scenario == "lostExit" {
		return 81
	}
	return 0
}

type splitTestInput struct {
	bytes.Buffer
	closed int
}

func (in *splitTestInput) Close() error {
	in.closed++
	return nil
}

func TestSplitPipeCancelled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r, w := io.Pipe()
		defer w.Close()
		in := &splitTestInput{}
		var waited, called, returned bool
		go func() {
			got, err := exchangeFlip(ctx, splitFlipWork{}, func(splitrecovery.FlipRef) (*splitReceipt, error) {
				called = true
				return nil, errFlipUnknown
			}, in, r, func() error {
				waited = true
				return nil
			})
			returned = got == nil && err == errFlipUnknown
		}()
		synctest.Wait()
		if in.Len() == 0 || in.closed != 0 || waited || called || returned {
			t.Fatal("writer did not block waiting for proposal")
		}
		cancel()
		synctest.Wait()
		if in.closed != 1 || !waited || called || !returned {
			t.Fatal("cancelled writer still active")
		}
	})
}

func TestSplitPipeRejectsQueuedReply(t *testing.T) {
	t.Parallel()
	var pin splitrecovery.FlipRef
	var response bytes.Buffer
	response.WriteString("true\n")
	for range 2 {
		var out bytes.Buffer
		r := bufio.NewReaderSize(&response, splitFrameLimit)
		if requestSplitAck(t.Context(), r, &out, pin) != errFlipUnknown {
			t.Fatal("accepted a queued reply")
		}
		offer, err := readSplitFrame[splitOffer](bufio.NewReaderSize(&out, splitFrameLimit))
		if err != nil || offer.Pin != pin || offer.Challenge == [32]byte{} {
			t.Fatal("missing challenge")
		}
		response.Reset()
		splitCheck(t, sendSplitFrame(&response, offer.Challenge))
	}
}

func TestSplitPipe(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"valid", "trailing", "malformed", "oversize", "duplicate", "refused", "panic", "waitError"} {
		t.Run(mode, func(t *testing.T) {
			var out bytes.Buffer
			var pin splitrecovery.FlipRef
			splitCheck(t, sendSplitFrame(&out, splitOffer{Pin: pin, Challenge: [32]byte{1}}))
			pre := false
			switch mode {
			case "trailing":
				out.WriteString("x")
			case "malformed":
				out.Truncate(out.Len() - 1)
				pre = true
			case "oversize":
				out = *bytes.NewBuffer(bytes.Repeat([]byte{' '}, splitFrameLimit+1))
				pre = true
			case "duplicate":
				out = *bytes.NewBuffer(append([]byte(`{"Pin":{},`), out.Bytes()[1:]...))
				pre = true
			}
			input := &splitTestInput{}
			called, waited := 0, 0
			defer func() {
				p := recover()
				if (mode == "panic" && p != errFlipUnknown) || (mode != "panic" && p != nil) || waited != 1 || input.closed != 1 ||
					(pre && called != 0) || (!pre && called != 1) {
					t.Fatal("incorrect writer lifecycle")
				}
			}()
			receipt, err := exchangeFlip(t.Context(), splitFlipWork{}, func(got splitrecovery.FlipRef) (*splitReceipt, error) {
				called++
				if mode == "panic" {
					panic(errFlipUnknown)
				}
				if got != pin || mode == "refused" {
					return nil, errFlipUnknown
				}
				return &splitReceipt{}, nil
			}, input, io.NopCloser(&out), func() error {
				waited++
				if input.closed != 1 || mode == "waitError" {
					return errFlipUnknown
				}
				return nil
			})
			if mode == "valid" {
				if err != nil || receipt == nil {
					t.Fatal("valid response refused")
				}
			} else if err != errFlipUnknown || receipt != nil {
				t.Fatal("invalid transport granted confirmation")
			}
		})
	}
}
