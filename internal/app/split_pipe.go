package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"sync"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
)

// One private pair of inherited pipes per writer. The launcher owns the
// executable, installation paths, key loading, deadline and cancellation.
// No path, key, credential or start authorization is taken from the pipe.
const splitFrameLimit = 32 << 10

type splitOffer struct {
	Pin       splitrecovery.FlipRef
	Challenge [32]byte
}

func sendSplitFrame(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil || len(data) >= splitFrameLimit {
		return errFlipUnknown
	}
	data = append(data, '\n')
	if n, err := w.Write(data); err != nil || n != len(data) {
		return errFlipUnknown
	}
	return nil
}

// Require the exact wire representation, including field names and order.
// Never return partial values, parser diagnostics or untrusted output.
func readSplitFrame[T any](r *bufio.Reader) (T, error) {
	var zero, value T
	line, err := r.ReadSlice('\n')
	if err != nil || len(line) > splitFrameLimit || json.Unmarshal(line, &value) != nil {
		return zero, errFlipUnknown
	}
	data, err := json.Marshal(value)
	if err != nil || !bytes.Equal(data, line[:len(line)-1]) {
		return zero, errFlipUnknown
	}
	return value, nil
}

// Only the supervisor can release the waiting transaction. The writer
// requires a single positive reply followed by a clean end of input.
func (a splitBackupAttempt) serveFlip(ctx context.Context, ref approval.SplitOrderRef, input io.Reader, output io.Writer) error {
	if ctx == nil || ctx.Err() != nil || input == nil || output == nil {
		return errFlipUnknown
	}
	r := bufio.NewReaderSize(input, splitFrameLimit)
	work, err := readSplitFrame[splitFlipWork](r)
	if err != nil {
		return errFlipUnknown
	}
	return a.flipOriginal(ctx, ref, work, func(pin splitrecovery.FlipRef) error {
		return requestSplitAck(ctx, r, output, pin)
	})
}

// A queued reply or an old acknowledgement must not release this writer.
// Freshness does not replace exclusive inheritance of the supervisor pipes.
func requestSplitAck(ctx context.Context, r *bufio.Reader, output io.Writer, pin splitrecovery.FlipRef) error {
	offer := splitOffer{Pin: pin}
	if _, err := rand.Read(offer.Challenge[:]); err != nil || offer.Challenge == [32]byte{} ||
		ctx.Err() != nil || sendSplitFrame(output, offer) != nil {
		return errFlipUnknown
	}
	ack, err := readSplitFrame[[32]byte](r)
	if err != nil || ack != offer.Challenge {
		return errFlipUnknown
	}
	if _, err := r.ReadByte(); err != io.EOF || ctx.Err() != nil {
		return errFlipUnknown
	}
	return nil
}

// exchangeFlip owns the started writer until wait returns. A proposal alone
// never proves process success. Even a failed or panicking callback must
// close the pipes and reap the child before releasing the supervisor.
func exchangeFlip(ctx context.Context, work splitFlipWork, propose splitProposal, input io.WriteCloser, output io.ReadCloser, wait func() error) (receipt *splitReceipt, err error) {
	closeIn := sync.OnceValue(input.Close)
	closeOut := sync.OnceValue(output.Close)
	stop := context.AfterFunc(ctx, func() {
		closeIn()
		closeOut()
	})
	defer func() {
		stop()
		failed := closeIn() != nil
		if closeOut() != nil {
			failed = true
		}
		if wait() != nil || failed || ctx.Err() != nil || err != nil {
			receipt, err = nil, errFlipUnknown
		}
	}()
	if ctx.Err() != nil || propose == nil || sendSplitFrame(input, work) != nil {
		return nil, errFlipUnknown
	}
	r := bufio.NewReaderSize(output, splitFrameLimit)
	offer, err := readSplitFrame[splitOffer](r)
	if err != nil || ctx.Err() != nil || offer.Challenge == [32]byte{} {
		return nil, errFlipUnknown
	}
	receipt, err = propose(offer.Pin)
	if err != nil || receipt == nil || ctx.Err() != nil || sendSplitFrame(input, offer.Challenge) != nil {
		return nil, errFlipUnknown
	}
	if closeIn() != nil {
		return nil, errFlipUnknown
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return nil, errFlipUnknown
	}
	return receipt, nil
}
