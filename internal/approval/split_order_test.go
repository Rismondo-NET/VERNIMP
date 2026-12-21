package approval

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func orderFixture(t *testing.T) (SplitOrder, SplitOrderRef) {
	t.Helper()
	s := spentExpectation(t)
	s.ExpiresMS = s.CreatedMS + 60000
	p := s.Plan
	h := audit.Head{Seq: p.H0.Seq + 3, Rows: p.H0.Rows + 3, Hash: strings.Repeat("c", 64)}
	i := splitrecovery.Intent{IntentRef: p.IntentRef, CellInstanceID: p.CellInstanceID, TenantID: p.TenantID,
		TenantName: p.TenantName, AdminID: p.AdminID, ServerVersion: p.ServerVersion, ChainHead: h}
	return SplitOrder{Spent: s, AuthenticatedMS: 1900, Intent: i}, SplitOrderRef{IntentRef: p.IntentRef, Digest: s.Digest, ChainHead: h}
}

func orderVault(t *testing.T, version uint32, key []byte) *vault.Vault {
	t.Helper()
	if key == nil {
		key = make([]byte, vault.KeySize)
		defer clear(key)
		if _, err := rand.Read(key); err != nil {
			t.Fatal("test key generation failed")
		}
	}
	v, err := vault.New(version, key)
	if err != nil {
		t.Fatal("test vault unavailable")
	}
	t.Cleanup(v.Zero)
	return v
}

func sealOrder(t *testing.T, v *vault.Vault, o SplitOrder) ([]byte, vault.Secret) {
	t.Helper()
	body, tag, err := SealSplitOrder(v, o)
	t.Cleanup(tag.Zero)
	if err != nil || len(body) == 0 || len(body) > 16<<10 || tag.Len() != sha256.Size {
		t.Fatal("valid order did not seal")
	}
	return body, tag
}

func orderTestTag(t *testing.T, v *vault.Vault, purpose string, body []byte) vault.Secret {
	t.Helper()
	raw, err := v.MAC(purpose, body)
	defer clear(raw)
	if err != nil {
		t.Fatal("test MAC unavailable")
	}
	tag := vault.NewSecret(raw)
	t.Cleanup(tag.Zero)
	return tag
}

func rejectOrder(t *testing.T, v *vault.Vault, ref SplitOrderRef, body []byte, tag vault.Secret) {
	t.Helper()
	if got, err := OpenSplitOrder(v, ref, body, tag); err != ErrInvalid || got != (SplitOrder{}) {
		t.Fatal("accepted invalid order or returned partial facts")
	}
}

func rejectOrderSeal(t *testing.T, v *vault.Vault, o SplitOrder) {
	t.Helper()
	body, tag, err := SealSplitOrder(v, o)
	defer tag.Zero()
	if err != ErrInvalid || body != nil || !tag.IsZero() {
		t.Fatal("invalid input produced admission evidence")
	}
}

func TestSplitOrderContract(t *testing.T) {
	v := orderVault(t, 7, nil)
	o, ref := orderFixture(t)
	body, tag := sealOrder(t, v, o)
	want := []byte(`{"Format":"offline-split-admission-v1","KeyVersion":7,"Order":{"Spent":` + store.JSONString(o.Spent) + `,"AuthenticatedMS":1900,"Intent":` + store.JSONString(o.Intent) + `}}`)
	exact := orderTestTag(t, v, "offline combined to split admission order v1", want)
	if !bytes.Equal(body, want) || !hmac.Equal(tag.Reveal(), exact.Reveal()) {
		t.Fatal("unexpected v1 byte or MAC contract")
	}
	if raw, err := json.Marshal(tag); err == nil || len(raw) != 0 || tag.String() != "[redacted]" {
		t.Fatal("order MAC must remain opaque")
	}
	again, second := sealOrder(t, v, o)
	if !bytes.Equal(body, again) || !hmac.Equal(tag.Reveal(), second.Reveal()) {
		t.Fatal("sealing identical facts was not deterministic")
	}
	second.Zero()
	clear(again)
	rejectOrder(t, v, ref, body, second)
	for range 2 {
		got, err := OpenSplitOrder(v, ref, body, tag)
		if err != nil || got != o || !bytes.Equal(body, want) || !hmac.Equal(tag.Reveal(), exact.Reveal()) {
			t.Fatal("order mismatch or borrowed input changed")
		}
	}
	for _, purpose := range []string{"offline combined to split plan preview v1", "offline combined to split migration intent v1", "offline combined to split admission order v2"} {
		rejectOrder(t, v, ref, body, orderTestTag(t, v, purpose, body))
	}
	other := o
	other.AuthenticatedMS--
	otherBody, otherTag := sealOrder(t, v, other)
	rejectOrder(t, v, ref, otherBody, tag)
	rejectOrder(t, v, ref, body, otherTag)
	other = o
	other.Spent.CreatedMS++
	other.Spent.ExpiresMS++
	other.Spent.UsedMS++
	otherBody, _ = sealOrder(t, v, other)
	rejectOrder(t, v, ref, otherBody, tag)
}

func TestSplitOrderIndependentHandover(t *testing.T) {
	v := orderVault(t, 1, nil)
	o, ref := orderFixture(t)
	body, tag := sealOrder(t, v, o)
	for name, change := range map[string]func(*SplitOrderRef){
		"empty":         func(r *SplitOrderRef) { *r = SplitOrderRef{} },
		"installation":  func(r *SplitOrderRef) { r.InstallationID = store.NewID("inst") },
		"approval":      func(r *SplitOrderRef) { r.ApprovalID = store.NewID("apv") },
		"attempt":       func(r *SplitOrderRef) { r.AttemptID = store.NewID("split") },
		"digest":        func(r *SplitOrderRef) { r.Digest = strings.Repeat("d", 64) },
		"head hash":     func(r *SplitOrderRef) { r.ChainHead.Hash = strings.Repeat("e", 64) },
		"head rows":     func(r *SplitOrderRef) { r.ChainHead.Rows++ },
		"head sequence": func(r *SplitOrderRef) { r.ChainHead.Seq++ },
	} {
		t.Run(name, func(t *testing.T) {
			r := ref
			change(&r)
			rejectOrder(t, v, r, body, tag)
		})
	}
	// A different valid plan with identical IDs and H still needs its own D.
	other := o
	other.Spent.Plan.ProjectionSHA256 = strings.Repeat("d", 64)
	d, err := other.Spent.Plan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	other.Spent.Digest = d
	b, m := sealOrder(t, v, other)
	rejectOrder(t, v, ref, b, m)
}

func TestSplitOrderInvalidFactsEvenWithMAC(t *testing.T) {
	v := orderVault(t, 1, nil)
	o, _ := orderFixture(t)
	for name, change := range map[string]func(*SplitOrder){
		"actor":           func(x *SplitOrder) { x.Spent.Actor = store.NewID("usr") },
		"attempt":         func(x *SplitOrder) { x.Spent.AttemptID = store.NewID("split") },
		"digest":          func(x *SplitOrder) { x.Spent.Digest = strings.Repeat("d", 64) },
		"schema":          func(x *SplitOrder) { x.Spent.Plan.SchemaVersion-- },
		"plan projection": func(x *SplitOrder) { x.Spent.Plan.ProjectionSHA256 = strings.Repeat("d", 64) },
		"large input":     func(x *SplitOrder) { x.Spent.Plan.TenantName = strings.Repeat("x", maxSplitOrderSize+1) },
		"H0":              func(x *SplitOrder) { x.Intent.ChainHead = x.Spent.Plan.H0 },
		"repeated hash":   func(x *SplitOrder) { x.Intent.ChainHead.Hash = x.Spent.Plan.H0.Hash },
		"wrong length":    func(x *SplitOrder) { x.Intent.ChainHead.Seq++; x.Intent.ChainHead.Rows++ },
		"head rows":       func(x *SplitOrder) { x.Intent.ChainHead.Rows-- },
		"installation":    func(x *SplitOrder) { x.Intent.InstallationID = store.NewID("inst") },
		"approval":        func(x *SplitOrder) { x.Intent.ApprovalID = store.NewID("apv") },
		"intent attempt":  func(x *SplitOrder) { x.Intent.AttemptID = store.NewID("split") },
		"cell":            func(x *SplitOrder) { x.Intent.CellInstanceID = store.NewID("inst") },
		"tenant":          func(x *SplitOrder) { x.Intent.TenantID = store.NewID("tenant") },
		"name":            func(x *SplitOrder) { x.Intent.TenantName += " 2" },
		"administrator":   func(x *SplitOrder) { x.Intent.AdminID = store.NewID("usr") },
		"release":         func(x *SplitOrder) { x.Intent.ServerVersion = "0.1.38" },
		"before preview":  func(x *SplitOrder) { x.AuthenticatedMS = x.Spent.Plan.PreviewMS - 1 },
		"after creation":  func(x *SplitOrder) { x.AuthenticatedMS = x.Spent.CreatedMS + 1 },
		"backwards":       func(x *SplitOrder) { x.Spent.UsedMS = x.Spent.CreatedMS - 1 },
		"deadline":        func(x *SplitOrder) { x.Spent.UsedMS = x.Spent.Plan.DeadlineMS },
		"lifetime":        func(x *SplitOrder) { x.Spent.ExpiresMS++ },
		"negative time":   func(x *SplitOrder) { x.AuthenticatedMS = math.MinInt64 },
		"overflow":        func(x *SplitOrder) { x.Spent.ExpiresMS = math.MaxInt64 },
	} {
		t.Run(name, func(t *testing.T) {
			x := o
			change(&x)
			rejectOrderSeal(t, v, x)
			// A matching reference and authentic bytes cannot cure invalid facts.
			r := SplitOrderRef{IntentRef: x.Intent.IntentRef, Digest: x.Spent.Digest, ChainHead: x.Intent.ChainHead}
			b := []byte(store.JSONString(splitOrderEnvelope{splitOrderFormat, 1, x}))
			rejectOrder(t, v, r, b, orderTestTag(t, v, splitOrderPurpose, b))
		})
	}
}

func TestSplitOrderTimeBounds(t *testing.T) {
	v := orderVault(t, 1, nil)
	o, r := orderFixture(t)
	o.Spent.Plan.DeadlineMS = 200000
	d, err := o.Spent.Plan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	o.Spent.Digest, r.Digest = d, d
	o.AuthenticatedMS = o.Spent.Plan.PreviewMS
	o.Spent.CreatedMS, o.Spent.UsedMS, o.Spent.ExpiresMS = 120000, 121000, 180000
	b, m := sealOrder(t, v, o)
	if got, err := OpenSplitOrder(v, r, b, m); err != nil || got != o {
		t.Fatal("exact two-minute age refused")
	}
	o.Spent.UsedMS++
	rejectOrderSeal(t, v, o)
	o.AuthenticatedMS = o.Spent.CreatedMS
	o.Spent.UsedMS = o.Spent.ExpiresMS
	rejectOrderSeal(t, v, o)
	o.Spent.UsedMS = o.Spent.CreatedMS
	sealOrder(t, v, o)
}

func TestSplitOrderCanonicalAndBounded(t *testing.T) {
	v := orderVault(t, 1, nil)
	o, r := orderFixture(t)
	body, tag := sealOrder(t, v, o)
	text := string(body)
	for name, altered := range map[string]string{
		"wrong format":    strings.Replace(text, splitOrderFormat, "offline-split-admission-v2", 1),
		"wrong version":   strings.Replace(text, `"KeyVersion":1`, `"KeyVersion":2`, 1),
		"unknown field":   `{"Phase":"ready",` + text[1:],
		"duplicate field": `{"KeyVersion":1,` + text[1:],
		"case alias":      strings.Replace(text, `"Spent"`, `"spent"`, 1),
		"escape":          strings.Replace(text, `"Example"`, `"\u0045xample"`, 1),
		"reordered":       strings.Replace(text, `"Format":"offline-split-admission-v1","KeyVersion":1`, `"KeyVersion":1,"Format":"offline-split-admission-v1"`, 1),
		"zero version":    strings.Replace(text, `"KeyVersion":1`, `"KeyVersion":0`, 1),
		"missing version": strings.Replace(text, `"KeyVersion":1,`, "", 1),
		"whitespace":      text + "\n",
		"trailing value":  text + "{}",
		"truncated":       text[:len(text)-1],
		"empty":           "",
		"oversize":        text + strings.Repeat(" ", maxSplitOrderSize+1-len(text)),
	} {
		t.Run(name, func(t *testing.T) {
			if altered == text {
				t.Fatal("fixture did not change")
			}
			b := []byte(altered)
			rejectOrder(t, v, r, b, orderTestTag(t, v, splitOrderPurpose, b))
		})
	}
	bad := bytes.Clone(body)
	bad[len(bad)/2] ^= 1
	rejectOrder(t, v, r, bad, tag)
	rejectOrder(t, v, r, body, vault.Secret{})
	for _, n := range []int{sha256.Size - 1, sha256.Size, sha256.Size + 1} {
		raw := make([]byte, n)
		copy(raw, tag.Reveal())
		if n == sha256.Size {
			raw[0] ^= 1
		}
		wrong := vault.NewSecret(raw)
		clear(raw)
		defer wrong.Zero()
		rejectOrder(t, v, r, body, wrong)
	}
}

func TestSplitOrderInstallationKey(t *testing.T) {
	key := make([]byte, vault.KeySize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		t.Fatal("test key generation failed")
	}
	v := orderVault(t, 7, key)
	o, r := orderFixture(t)
	body, tag := sealOrder(t, v, o)
	if got, err := OpenSplitOrder(orderVault(t, 7, key), r, body, tag); err != nil || got != o {
		t.Fatal("same installation key did not reopen order")
	}
	rejectOrder(t, orderVault(t, 8, key), r, body, tag)
	rejectOrder(t, orderVault(t, 7, nil), r, body, tag)
	v.Zero()
	for _, invalid := range []*vault.Vault{nil, {}, orderVault(t, 0, key), v} {
		rejectOrderSeal(t, invalid, o)
		rejectOrder(t, invalid, r, body, tag)
	}
}
