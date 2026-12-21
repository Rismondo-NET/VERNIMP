package approval

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const orderChildMarker = "split-order-test-child"

type orderReadFixture struct {
	Ref  SplitOrderRef
	Want SplitOrder // equality assertion only, never used to build Ref
}

func TestSplitOrderProcessChange(t *testing.T) {
	if n := len(os.Args); n >= 4 && os.Args[n-3] == "--" && os.Args[n-2] == orderChildMarker {
		splitOrderChild(t, os.Args[n-1])
		return
	}

	// Pin the handover before the writer starts. Neither the stored bytes nor
	// the writer's output supply any part of the reader's reference.
	order, ref := orderFixture(t)
	wrongHead, wrongInstallation := ref, ref
	wrongHead.ChainHead.Hash = strings.Repeat("d", 64)
	wrongInstallation.InstallationID = store.NewID("inst")
	key, otherKey := make([]byte, vault.KeySize), make([]byte, vault.KeySize)
	defer clear(key)
	defer clear(otherKey)
	for _, k := range [][]byte{key, otherKey} {
		if _, err := rand.Read(k); err != nil {
			t.Fatal("could not generate installation test key")
		}
	}

	dir := t.TempDir()
	runSplitOrderChild(t, dir, key, "seal", order)
	// Each Run waits for exit. Change exactly one independent input per
	// rejection and require successful reopening of the same bytes afterwards.
	runSplitOrderChild(t, dir, key, "wrong-head", orderReadFixture{Ref: wrongHead})
	runSplitOrderChild(t, dir, key, "wrong-installation", orderReadFixture{Ref: wrongInstallation})
	runSplitOrderChild(t, dir, otherKey, "wrong-key", orderReadFixture{Ref: ref})
	runSplitOrderChild(t, dir, key, "open", orderReadFixture{Ref: ref, Want: order})
}

func runSplitOrderChild(t *testing.T, dir string, key []byte, phase string, input any) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("test executable unavailable")
	}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal("could not encode synthetic input")
	}
	ctx, cancel := clock.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSplitOrderProcessChange$", "--", orderChildMarker, phase)
	cmd.Dir = dir
	scratch := t.TempDir()
	cmd.Env = []string{"TEMP=" + scratch, "TMP=" + scratch, "TMPDIR=" + scratch, "GOMAXPROCS=2"}
	cmd.Stdin = io.MultiReader(bytes.NewReader(key), bytes.NewReader(data))
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); ctx.Err() != nil {
		t.Fatalf("%s child exceeded test deadline", phase)
	} else if err != nil {
		t.Fatalf("%s child failed", phase)
	}
	// A successful child that matched no test is not proof. Never forward output.
	if !bytes.Contains(out.Bytes(), []byte(orderChildMarker+":"+phase+"\n")) {
		t.Fatalf("%s child did not confirm the expected result", phase)
	}
}

func splitOrderChild(t *testing.T, phase string) {
	key := make([]byte, vault.KeySize)
	if _, err := io.ReadFull(os.Stdin, key); err != nil {
		clear(key)
		t.Fatal("missing synthetic installation key")
	}
	v, err := vault.New(7, key)
	clear(key)
	if err != nil {
		t.Fatal("could not initialize test vault")
	}
	defer v.Zero()
	input := json.NewDecoder(os.Stdin)
	// Test-only transport in the parent's fresh private directory. Keep the
	// detached tag out of stdout, stderr, arguments and environment.
	const file = "synthetic-order.bin"
	switch phase {
	case "seal":
		var order SplitOrder
		if input.Decode(&order) != nil {
			t.Fatal("missing synthetic order")
		}
		body, tag := sealOrder(t, v, order)
		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal("test transport unavailable")
		}
		_, tagErr := f.Write(tag.Reveal())
		_, bodyErr := f.Write(body)
		if closeErr := f.Close(); tagErr != nil || bodyErr != nil || closeErr != nil {
			t.Fatal("could not pass sealed test order")
		}
	case "open", "wrong-head", "wrong-installation", "wrong-key":
		var check orderReadFixture
		if input.Decode(&check) != nil {
			t.Fatal("missing independent order reference")
		}
		data, err := os.ReadFile(file)
		defer clear(data)
		if err != nil || len(data) <= sha256.Size || len(data) > sha256.Size+maxSplitOrderSize {
			t.Fatal("incomplete sealed test order")
		}
		tag := vault.NewSecret(data[:sha256.Size])
		defer tag.Zero()
		body := data[sha256.Size:]
		if phase == "open" {
			got, err := OpenSplitOrder(v, check.Ref, body, tag)
			if err != nil || got != check.Want {
				t.Fatal("fresh process could not recover the expected order")
			}
		} else {
			rejectOrder(t, v, check.Ref, body, tag)
		}
	default:
		t.Fatal("unknown test phase")
	}
	if _, err := io.WriteString(os.Stdout, orderChildMarker+":"+phase+"\n"); err != nil {
		t.Fatal("could not confirm child result")
	}
}
