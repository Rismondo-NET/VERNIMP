package app

import "testing"

func TestRetainedSplitDigest(t *testing.T) {
	const a, b = "sec_000000000000000000000001", "sec_000000000000000000000002"
	probe := retainedSplitRow{"kek-check", "kek-check", 1, [32]byte{1}, [32]byte{2}}
	row := retainedSplitRow{"synthetic", "test", 2, [32]byte{3}, [32]byte{4}}
	want, err := (retainedSplitSecrets{a: probe, b: row}).digest()
	if err != nil {
		t.Fatal(err)
	}
	for range 32 {
		if d, err := (retainedSplitSecrets{b: row, a: probe}).digest(); err != nil || d != want {
			t.Fatal("unstable digest")
		}
	}
	for _, bad := range []retainedSplitSecrets{nil, {a: row}, {a: probe, b: probe}, {a: probe, "bad": row}} {
		if d, err := bad.digest(); err == nil || d != ([32]byte{}) {
			t.Fatal("invalid inventory accepted")
		}
	}
	for _, change := range []func(*retainedSplitRow){
		func(r *retainedSplitRow) { r.object += "x" }, func(r *retainedSplitRow) { r.purpose += "x" },
		func(r *retainedSplitRow) { r.created++ }, func(r *retainedSplitRow) { r.wrapped[1]++ }, func(r *retainedSplitRow) { r.ciphertext[1]++ },
	} {
		other := row
		change(&other)
		if d, err := (retainedSplitSecrets{a: probe, b: other}).digest(); err != nil || d == want {
			t.Fatal("changed row not distinguished")
		}
	}
}
