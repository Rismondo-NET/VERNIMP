package kubernetes

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/kubernetesdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	namespace  = "shop"
	secretName = "shop-tls"
)

type object = map[string]any

type fixture struct {
	*kubernetesdouble.Double
	t       *testing.T
	a       *Adapter
	target  adapters.Target
	req     adapters.Request
	binding adapters.Binding
	change  adapters.Change
	old     string // fingerprint of the certificate that was there first
}

// empty prepares a delivery into a cluster without secrets.
func empty(t *testing.T, missing string) *fixture {
	t.Helper()
	clk := clock.Real()
	d := kubernetesdouble.Start(t, clk)
	d.AllowSecret(namespace, secretName, missing == missingCreate)
	root, rootKey := kubernetesdouble.Issue(t, clk, "Example Root", nil, nil)
	leaf, key := kubernetesdouble.Issue(t, clk, "shop.example.test", root, rootKey)
	pem, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pem.Zero)
	f := &fixture{Double: d, t: t, a: New(), binding: bindingOf(place{namespace, secretName}),
		req: adapters.Request{Bundle: pki.Bundle{Leaf: leaf, Chain: []*x509.Certificate{root}}, Key: pem, Fingerprint: pki.Fingerprint(leaf)}}
	f.binding.Params[OptionMissing] = missing
	f.change.To = contentName(f.req.Bundle)
	f.connect(d.CAPEM)
	return f
}

func (f *fixture) connect(ca string) {
	f.t.Helper()
	clk := clock.Real()
	cfg, err := netguard.DeviceTLS(f.Host, nil, ca, clk.Now)
	if err != nil {
		f.t.Fatal(err)
	}
	var guard netguard.Guard
	f.target = adapters.Target{BaseURL: "https://" + f.Address(), Token: vault.SecretString(f.Token), Now: clk.Now,
		HTTP: guard.Client(netguard.Policy{AllowLoopback: true, PrivateOnly: true}, netguard.Options{TLS: cfg, DisableKeepAlives: true})}
}

// start prepares the replacement of a certificate that is there already.
func start(t *testing.T, change func(o, metadata, data object)) *fixture {
	t.Helper()
	f := empty(t, missingStop)
	f.old = f.PutCertificate(namespace, secretName, change)
	f.planned()
	return f
}

// planned takes what the secret holds now as what a plan recorded.
func (f *fixture) planned() {
	f.t.Helper()
	st, err := f.a.ReadBack(f.t.Context(), f.target, f.change.To, []adapters.Binding{f.binding})
	if err != nil {
		f.t.Fatal(err)
	}
	f.change.From, f.change.Planned = "", st.Bindings[f.binding.Key()]
	if len(f.change.Planned) == 2 {
		f.change.From = f.change.Planned[0]
	}
}

func (f *fixture) upload() error {
	return f.a.Upload(f.t.Context(), f.target, f.binding, f.change, f.req)
}
func (f *fixture) plan() (adapters.Plan, error) {
	return f.a.Plan(f.t.Context(), f.target, f.req, []adapters.Binding{f.binding})
}
func (f *fixture) held() string { return f.Fingerprint(namespace, secretName) }

func (f *fixture) want(err error, kind remote.Kind, code string) {
	f.t.Helper()
	if err == nil || remote.KindOf(err) != kind || cause.Of(err).Code != code {
		f.t.Fatalf("got %v (%s, %s), want %s, %s", err, remote.KindOf(err), cause.Of(err).Code, kind, code)
	}
	f.clean(fmt.Sprintf("%v %+v %v", err, cause.Of(err), cause.Sentence(cause.Of(err), false)))
}

// clean fails if text holds the token or a private key.
func (f *fixture) clean(text string) {
	f.t.Helper()
	for _, s := range append(f.Sensitive(), f.Token, string(f.req.Key.Reveal())) {
		if strings.Contains(text, s) {
			f.t.Fatal("output holds a secret of the delivery")
		}
	}
}

func TestDeliveryReplacesOnlyTheCertificate(t *testing.T) {
	f := start(t, func(o, m, data object) {
		o["futureField"] = object{"kept": true}
		m["labels"] = object{"app": "shop", managedByLabel: managedByUs}
		m["annotations"] = object{"example.test/owner": "shop team", "cert-manager.io/allow-direct-injection": "true"}
		m["labels"].(object)[instanceLabel] = "shop"
		data["ca.crt"], data["other"] = "Y2E=", "a2VlcA=="
	})
	before := f.Object(namespace, secretName)
	p, err := f.plan()
	if err != nil || p.ObjectExists || p.Places[0].Replaces != f.change.From || p.Places[0].ReplacesNotAfter.IsZero() || len(p.Changes) != 3 || !strings.Contains(p.Changes[1], "If Argo CD manages it") || !strings.Contains(p.Changes[2], "ca.crt") {
		t.Fatalf("plan %+v: %v", p, err)
	}
	if f.Counts().Attempts != 0 {
		t.Fatal("planning wrote to the cluster")
	}
	if err := f.upload(); err != nil {
		t.Fatal(err)
	}
	after := f.Object(namespace, secretName)
	certs, err := pki.ParseCertificatesPEM(f.Data(namespace, secretName, certKey))
	if err != nil || len(certs) != 2 || pki.Fingerprint(certs[0]) != f.req.Fingerprint || string(f.Data(namespace, secretName, keyKey)) != string(f.req.Key.Reveal()) {
		t.Fatalf("the secret does not hold the chain and key: %v", err)
	}
	for _, o := range []object{before, after} {
		delete(o["metadata"].(object), "resourceVersion")
		delete(o["data"].(object), certKey)
		delete(o["data"].(object), keyKey)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("something else changed:\n%v\n%v", before, after)
	}
	st, err := f.a.ReadBack(t.Context(), f.target, f.change.To, []adapters.Binding{f.binding})
	if err != nil || !st.Selects(f.binding.Key(), f.change.To) || !st.ObjectExists || st.ObjectFingerprint != f.req.Fingerprint {
		t.Fatalf("read back %+v: %v", st, err)
	}
	if err := f.upload(); err != nil || f.Counts().Attempts != 1 {
		t.Fatalf("a repeat wrote again: %v, %+v", err, f.Counts())
	}
	if p, err := f.plan(); err != nil || !p.ObjectExists || len(p.Changes) != 0 {
		t.Fatalf("plan after delivery %+v: %v", p, err)
	}
	for _, r := range f.Requests() {
		if !strings.HasSuffix(r, "/namespaces/shop/secrets/shop-tls") && !strings.HasSuffix(r, "/selfsubjectaccessreviews") {
			t.Fatalf("unexpected request %s", r)
		}
	}
}

func TestMissingSecretNeedsTheChoice(t *testing.T) {
	f := empty(t, missingStop)
	_, err := f.plan()
	f.want(err, remote.Terminal, cause.KubernetesSecretMissing)
	if e, _ := remote.As(err); !e.Missing {
		t.Error("the secret is not reported as missing")
	}
	f.want(f.upload(), remote.Terminal, cause.KubernetesSecretMissing)
	if f.Counts().Attempts != 0 {
		t.Fatal("wrote without the choice")
	}

	f = empty(t, missingCreate)
	if p, err := f.plan(); err != nil || len(p.Changes) != 1 || !strings.HasPrefix(p.Changes[0], "Create the TLS secret shop/shop-tls") {
		t.Fatalf("plan %+v: %v", p, err)
	}
	st, err := f.a.ReadBack(t.Context(), f.target, f.change.To, []adapters.Binding{f.binding})
	if err != nil || st.ObjectExists || !st.EmptySelections[f.binding.Key()] {
		t.Fatalf("read back %+v: %v", st, err)
	}
	if err := f.upload(); err != nil {
		t.Fatal(err)
	}
	o := f.Object(namespace, secretName)
	if f.held() != f.req.Fingerprint || o["type"] != tlsType || o["metadata"].(object)["labels"].(object)[managedByLabel] != managedByUs {
		t.Fatalf("created %v", o["metadata"])
	}

	// There is nothing to go back to, and nobody replaced anything.
	f.change = adapters.Change{From: f.change.To, Restoring: true}
	f.want(f.a.CheckChange(t.Context(), f.target, f.binding, f.change), remote.Conflict, cause.KubernetesSecretCreated)

	// Someone else creates it first.
	f = empty(t, missingCreate)
	var theirs string
	f.BeforeWrite(func() { theirs = f.PutCertificate(namespace, secretName, nil) })
	f.want(f.upload(), remote.Retryable, cause.KubernetesSecretChanged)
	f.want(f.upload(), remote.Conflict, cause.KubernetesSecretAppeared)
	if f.held() != theirs {
		t.Fatal("overwrote the secret of someone else")
	}

	f = empty(t, missingCreate)
	f.binding.Params[ParamNamespace] = "missing"
	f.Allow(kubernetesdouble.Rule{Verbs: []string{"get", "update", "create"}})
	f.want(f.upload(), remote.Terminal, cause.KubernetesNamespaceMissing)
}

func TestConcurrentChangeIsNeverOverwritten(t *testing.T) {
	// Another field changes: the next attempt keeps it.
	f := start(t, nil)
	edited := f.Object(namespace, secretName)
	f.BeforeWrite(func() {
		f.Put(namespace, secretName, func(o, m, _ object) {
			o["data"], m["labels"] = edited["data"], object{"added": "meanwhile"}
		})
	})
	f.want(f.upload(), remote.Retryable, cause.KubernetesSecretChanged)
	if f.held() != f.old {
		t.Fatal("overwrote a concurrent change")
	}
	if err := f.upload(); err != nil || f.held() != f.req.Fingerprint || f.Object(namespace, secretName)["metadata"].(object)["labels"].(object)["added"] != "meanwhile" {
		t.Fatalf("the second attempt lost the label: %v", err)
	}
	// The certificate changes: VERNIMP stops.
	f = start(t, nil)
	theirs := f.PutCertificate(namespace, secretName, nil)
	f.want(f.upload(), remote.Conflict, cause.KubernetesCertificateChanged)
	if f.held() != theirs || f.Counts().Attempts != 0 {
		t.Fatal("overwrote another certificate")
	}
}

// Every way in which the secret can stop being the one of the plan, for a
// delivery and for a rollback. Nothing may be written, and the reason has to
// say what happened.
func TestOnlyThePlannedSecretIsWritten(t *testing.T) {
	edit := func(change func(f *fixture, data object)) func(*fixture) {
		return func(f *fixture) {
			held := f.Object(namespace, secretName)
			f.Put(namespace, secretName, func(o, _, _ object) {
				o["data"] = held["data"]
				change(f, held["data"].(object))
			})
		}
	}
	again := func(change func(*fixture)) func(*fixture) {
		return func(f *fixture) {
			held := f.Object(namespace, secretName)
			f.Delete(namespace, secretName)
			f.Put(namespace, secretName, func(o, _, _ object) { o["data"] = held["data"] })
			change(f)
		}
	}
	newline := edit(func(f *fixture, data object) {
		data[certKey] = base64.StdEncoding.EncodeToString(append(f.Data(namespace, secretName, certKey), '\n'))
	})
	for name, c := range map[string]struct {
		change func(*fixture)
		code   string
		say    string
	}{
		"replaced, same content":  {again(func(*fixture) {}), cause.KubernetesSecretReplaced, "deleted and created again"},
		"replaced, other text":    {again(newline), cause.KubernetesSecretReplaced, "deleted and created again"},
		"replaced, other content": {again(func(f *fixture) { f.PutCertificate(namespace, secretName, nil) }), cause.KubernetesSecretReplaced, "deleted and created again"},
		"deleted":                 {func(f *fixture) { f.Delete(namespace, secretName) }, cause.KubernetesSecretDeleted, "was deleted after"},
		"other certificate":       {func(f *fixture) { f.PutCertificate(namespace, secretName, nil) }, cause.KubernetesCertificateChanged, "was changed"},
		"other text":              {newline, cause.KubernetesCertificateChanged, "was changed"},
		"other key":               {edit(func(_ *fixture, data object) { data[keyKey] = "" }), cause.KubernetesCertificateChanged, "was changed"},
	} {
		for _, restoring := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, rollback %v", name, restoring), func(t *testing.T) {
				f := start(t, nil)
				f.binding.Params[OptionMissing] = missingCreate // even then nothing is created here
				f.AllowSecret(namespace, secretName, true)
				if restoring {
					// Deliver the next version, then go back to this one.
					first := f.req
					if err := f.upload(); err != nil {
						t.Fatal(err)
					}
					planned := f.change.Planned
					root, rootKey := kubernetesdouble.Issue(t, clock.Real(), "Example Root", nil, nil)
					leaf, key := kubernetesdouble.Issue(t, clock.Real(), "shop.example.test", root, rootKey)
					pem, err := pki.MarshalPKCS8(key)
					if err != nil {
						t.Fatal(err)
					}
					defer pem.Zero()
					f.planned()
					f.req = adapters.Request{Bundle: pki.Bundle{Leaf: leaf, Chain: []*x509.Certificate{root}}, Key: pem, Fingerprint: pki.Fingerprint(leaf)}
					f.change.To = contentName(f.req.Bundle)
					if err := f.upload(); err != nil {
						t.Fatal(err)
					}
					f.change = adapters.Change{From: f.change.To, To: contentName(first.Bundle), Planned: f.change.Planned, Restoring: true}
					f.req = first
					if strings.Fields(planned[1])[1] != strings.Fields(f.change.Planned[1])[1] {
						t.Fatal("a delivery made another object")
					}
				}
				before := f.Counts().Attempts
				c.change(f)
				held := f.Object(namespace, secretName)
				check := f.a.CheckChange(t.Context(), f.target, f.binding, f.change)
				for _, err := range []error{check, f.upload()} {
					f.want(err, remote.Conflict, c.code)
					if s := cause.Sentence(cause.Of(err), false); !strings.Contains(s, c.say) || strings.Contains(s, "rollback") != restoring || !strings.Contains(s, "preview and deliver again") {
						t.Fatal(s)
					}
				}
				if !reflect.DeepEqual(held, f.Object(namespace, secretName)) || f.Counts().Attempts != before {
					t.Fatal("wrote to a secret that was not planned")
				}
			})
		}
	}
	// Labels are not part of what was planned.
	f := start(t, nil)
	held := f.Object(namespace, secretName)
	f.Put(namespace, secretName, func(o, m, _ object) { o["data"], m["labels"] = held["data"], object{"app": "shop"} })
	if err := f.upload(); err != nil || f.held() != f.req.Fingerprint {
		t.Fatal(err)
	}
}

// A secret that appears after the plan is never taken over, whatever it holds.
func TestPlannedCreateNeverUpdates(t *testing.T) {
	for name, put := range map[string]func(*fixture){
		"empty fields": func(f *fixture) {
			f.Put(namespace, secretName, func(_, _, d object) { d[certKey], d[keyKey] = "", "" })
		},
		"no fields":           func(f *fixture) { f.Put(namespace, secretName, nil) },
		"another certificate": func(f *fixture) { f.PutCertificate(namespace, secretName, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			f := empty(t, missingCreate)
			p, err := f.plan()
			if err != nil || len(p.Places[0].Current) != 0 {
				t.Fatalf("plan %+v: %v", p, err)
			}
			put(f)
			held := f.Object(namespace, secretName)
			f.want(f.a.CheckChange(t.Context(), f.target, f.binding, f.change), remote.Conflict, cause.KubernetesSecretAppeared)
			f.want(f.upload(), remote.Conflict, cause.KubernetesSecretAppeared)
			if f.Counts().Attempts != 0 || !reflect.DeepEqual(held, f.Object(namespace, secretName)) {
				t.Fatal("a planned create became an update")
			}
			// A new plan covers it.
			f.planned()
			if err := f.upload(); err != nil || f.held() != f.req.Fingerprint {
				t.Fatal(err)
			}
		})
	}
	// The answer of the create is lost: the repeat finds its own content.
	f := empty(t, missingCreate)
	f.SetFaults(kubernetesdouble.Faults{LostAnswer: 1})
	f.want(f.upload(), remote.Unknown, cause.DeviceUnreachable)
	if err := f.upload(); err != nil || f.Counts().Writes != 1 || f.held() != f.req.Fingerprint {
		t.Fatalf("%v, %+v", err, f.Counts())
	}
	// It is lost, and someone else changes the new secret before the repeat.
	f = empty(t, missingCreate)
	f.SetFaults(kubernetesdouble.Faults{LostAnswer: 1})
	f.want(f.upload(), remote.Unknown, cause.DeviceUnreachable)
	theirs := f.PutCertificate(namespace, secretName, nil)
	f.want(f.upload(), remote.Conflict, cause.KubernetesSecretAppeared)
	if f.held() != theirs {
		t.Fatal("overwrote the secret of someone else")
	}
}

// Only the certificate with the complete chain in the right order counts.
func TestDeliveredMeansTheWholeChain(t *testing.T) {
	f := empty(t, missingStop)
	second, _ := kubernetesdouble.Issue(t, clock.Real(), "Example second CA", nil, nil)
	other, _ := kubernetesdouble.Issue(t, clock.Real(), "Example other CA", nil, nil)
	leaf, first := f.req.Bundle.Leaf, f.req.Bundle.Chain[0]
	f.req.Bundle.Chain = append(f.req.Bundle.Chain, second)
	f.change.To = contentName(f.req.Bundle)
	put := func(cert []byte) {
		f.Put(namespace, secretName, func(_, _, d object) {
			d[certKey], d[keyKey] = base64.StdEncoding.EncodeToString(cert), base64.StdEncoding.EncodeToString(f.req.Key.Reveal())
		})
	}
	want := f.req.Bundle.PEM()
	for name, cert := range map[string][]byte{
		"no chain":        pki.EncodeCertificatesPEM(leaf),
		"part of it":      pki.EncodeCertificatesPEM(leaf, first),
		"other order":     pki.EncodeCertificatesPEM(leaf, second, first),
		"extra":           pki.EncodeCertificatesPEM(leaf, first, second, other),
		"twice":           pki.EncodeCertificatesPEM(leaf, first, first, second),
		"other chain":     pki.EncodeCertificatesPEM(leaf, other, second),
		"not certificate": append(append([]byte{}, want...), "-----BEGIN EXAMPLE-----\nAAAA\n-----END EXAMPLE-----\n"...),
	} {
		t.Run(name, func(t *testing.T) {
			put(cert)
			f.planned()
			p, err := f.plan()
			if err != nil || p.ObjectExists || len(p.Changes) != 2 || !strings.Contains(p.Changes[1], "This delivery repairs it") {
				t.Fatalf("plan %+v: %v", p, err)
			}
			st, err := f.a.ReadBack(t.Context(), f.target, f.change.To, []adapters.Binding{f.binding})
			if err != nil || st.ObjectExists || st.Selects(f.binding.Key(), f.change.To) || st.Fingerprints[f.binding.Key()] != f.req.Fingerprint {
				t.Fatalf("read back %+v: %v", st, err)
			}
			if err := f.upload(); err != nil || string(f.Data(namespace, secretName, certKey)) != string(want) {
				t.Fatalf("not repaired: %v", err)
			}
		})
	}
	// Another spelling of the same content needs no write.
	put([]byte("shop certificate\n" + string(want) + "\n"))
	writes := f.Counts().Writes
	if p, err := f.plan(); err != nil || !p.ObjectExists || len(p.Changes) != 0 || f.upload() != nil || f.Counts().Writes != writes {
		t.Fatalf("plan %+v: %v", p, err)
	}
}

func TestSecretsVERNIMPDoesNotChange(t *testing.T) {
	label := func(key, value string) func(o, m, d object) {
		return func(_, m, _ object) { m["labels"] = object{key: value} }
	}
	note := func(key string) func(o, m, d object) {
		return func(_, m, _ object) { m["annotations"] = object{key: "shop"} }
	}
	for name, c := range map[string]struct {
		change func(o, m, d object)
		code   string
		owner  string
	}{
		"type":             {func(o, _, _ object) { o["type"] = "Opaque" }, cause.KubernetesSecretType, "Opaque"},
		"immutable":        {func(o, _, _ object) { o["immutable"] = true }, cause.KubernetesSecretImmutable, ""},
		"deleting":         {func(_, m, _ object) { m["deletionTimestamp"] = "2026-01-02T03:04:05Z" }, cause.KubernetesSecretDeleting, ""},
		"owner reference":  {func(_, m, _ object) { m["ownerReferences"] = []any{object{"kind": "Certificate", "name": "shop"}} }, cause.KubernetesSecretOwned, "Certificate shop"},
		"cert-manager":     {note("cert-manager.io/certificate-name"), cause.KubernetesSecretOwned, "cert-manager"},
		"cert-manager fao": {label("controller.cert-manager.io/fao", "true"), cause.KubernetesSecretOwned, "cert-manager"},
		"Argo CD":          {note("argocd.argoproj.io/tracking-id"), cause.KubernetesSecretOwned, "Argo CD"},
		"Flux":             {label("kustomize.toolkit.fluxcd.io/name", "shop"), cause.KubernetesSecretOwned, "Flux"},
		"Helm":             {note("meta.helm.sh/release-name"), cause.KubernetesSecretOwned, "Helm"},
		"managed by":       {label(managedByLabel, "Terraform"), cause.KubernetesSecretOwned, "Terraform"},
		"External Secrets": {label("reconcile.external-secrets.io/managed", "true"), cause.KubernetesSecretOwned, "External Secrets"},
		"Rancher":          {note("objectset.rio.cattle.io/id"), cause.KubernetesSecretOwned, "Rancher"},
		"Config Sync":      {note("configmanagement.gke.io/managed"), cause.KubernetesSecretOwned, "Config Sync"},
		"Reflector":        {note("reflector.v1.k8s.emberstack.com/reflects"), cause.KubernetesSecretOwned, "Reflector"},
		"Replicator":       {note("replicator.v1.mittwald.de/replicate-from"), cause.KubernetesSecretOwned, "Kubernetes Replicator"},
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t, c.change)
			_, err := f.plan()
			f.want(err, remote.Terminal, c.code)
			err = f.upload()
			f.want(err, remote.Terminal, c.code)
			if s := cause.Sentence(cause.Of(err), false); !strings.Contains(s, "shop/shop-tls") || !strings.Contains(s, c.owner) {
				t.Fatal(s)
			}
			if f.Counts().Attempts != 0 || f.held() != f.old {
				t.Fatal("tried to write")
			}
		})
	}
	// A source others copy from belongs to nobody else.
	f := start(t, note("replicator.v1.mittwald.de/replicate-to"))
	if err := f.upload(); err != nil {
		t.Fatal(err)
	}
}

func TestMissingRightsAreNamed(t *testing.T) {
	names := []string{secretName}
	for verb, rules := range map[string][]kubernetesdouble.Rule{
		"get":    nil,
		"update": {{Namespace: namespace, Verbs: []string{"get"}, Names: names}},
		"create": {{Namespace: namespace, Verbs: []string{"get", "update"}, Names: names}},
	} {
		f := empty(t, missingCreate)
		if verb != "create" {
			f.PutCertificate(namespace, secretName, nil)
			f.planned()
		}
		f.Allow(rules...)
		_, err := f.plan()
		f.want(err, remote.Terminal, cause.KubernetesAccessMissing)
		if s := cause.Sentence(cause.Of(err), false); !strings.Contains(s, "may not "+verb+" the secret shop-tls in the namespace shop") {
			t.Fatal(s)
		}
		// The right goes away after planning.
		f.want(f.upload(), remote.Terminal, cause.KubernetesAccessMissing)
		if f.Counts().Writes != 0 {
			t.Fatal("wrote without the right")
		}
	}
	// A long name does not hide the reason.
	f := start(t, nil)
	f.binding.Params[ParamSecret] = strings.Repeat("a", 100)
	f.want(f.upload(), remote.Terminal, cause.KubernetesAccessMissing)
}

func TestToken(t *testing.T) {
	f := start(t, nil)
	now := clock.Real().Now()
	f.target.Token = vault.SecretString(f.NewToken(now.Add(10 * 24 * time.Hour)))
	p, err := f.plan()
	if err != nil || !strings.Contains(p.Changes[len(p.Changes)-1], "token of this connection expires on ") {
		t.Fatalf("plan %+v: %v", p, err)
	}
	inv, err := f.a.Inventory(t.Context(), f.target)
	if err != nil || inv.CredentialExpires.Unix() != now.Add(10*24*time.Hour).Unix() {
		t.Fatalf("expiry %s: %v", inv.CredentialExpires, err)
	}
	f.target.Token = vault.SecretString(f.NewToken(now.Add(-time.Hour)))
	f.SetFaults(kubernetesdouble.Faults{Expired: true})
	f.want(f.upload(), remote.Unauthorized, cause.KubernetesTokenExpired)
	f.target.Token = vault.SecretString(f.NewToken(time.Time{}))
	f.want(f.upload(), remote.Unauthorized, cause.CredentialRejected)
	// As kubectl prints it from the secret.
	f.target.Token = vault.SecretString(base64.StdEncoding.EncodeToString([]byte(f.Token)))
	f.want(f.upload(), remote.Terminal, cause.KubernetesTokenFormat)
}

func TestIdentityIsTheServiceAccount(t *testing.T) {
	f := empty(t, missingStop)
	for range 2 {
		if id, err := f.a.Identity(t.Context(), f.target); err != nil || id != f.Double.Identity() {
			t.Fatalf("identity %q: %v", id, err)
		}
		// Neither a new server key nor a new token is another account.
		f.RenewServer()
		f.target.Token = vault.SecretString(f.NewToken(time.Time{}))
	}
	identity := func() error { _, err := f.a.Identity(t.Context(), f.target); return err }
	f.SetFaults(kubernetesdouble.Faults{User: "admin@example.test"})
	f.want(identity(), remote.Terminal, cause.KubernetesNotServiceAccount)
	f.SetFaults(kubernetesdouble.Faults{Old: true})
	f.want(identity(), remote.Terminal, cause.KubernetesVersionUnsupported)
	other := kubernetesdouble.Start(t, clock.Real())
	f.connect(other.CAPEM)
	seen := len(f.Requests())
	f.want(identity(), remote.Retryable, cause.KubernetesUntrusted)
	if len(f.Requests()) != seen {
		t.Fatal("sent the token to a server with another CA")
	}
}

func TestAnswersOfTheServer(t *testing.T) {
	for name, c := range map[string]struct {
		faults  kubernetesdouble.Faults
		kind    remote.Kind
		code    string
		written bool
	}{
		"not Kubernetes": {kubernetesdouble.Faults{NotKubernetes: true}, remote.Terminal, cause.KubernetesAPIUnexpected, false},
		"rate limit":     {kubernetesdouble.Faults{RateLimited: 1}, remote.RateLimited, cause.DeviceRateLimited, false},
		"lost request":   {kubernetesdouble.Faults{LostRequest: 1}, remote.Unknown, cause.DeviceUnreachable, false},
		"lost answer":    {kubernetesdouble.Faults{LostAnswer: 1}, remote.Unknown, cause.DeviceUnreachable, true},
		"admission":      {kubernetesdouble.Faults{Refusal: `admission webhook "policy.example.test" denied the request: change freeze`}, remote.Terminal, cause.KubernetesRefused, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t, nil)
			f.SetFaults(c.faults)
			err := f.upload()
			f.want(err, c.kind, c.code)
			if (f.held() == f.req.Fingerprint) != c.written {
				t.Fatal("wrong certificate in the secret")
			}
			if s := cause.Sentence(cause.Of(err), false); c.faults.Refusal != "" && !strings.Contains(s, "change freeze") {
				t.Fatal(s)
			}
			if err := f.upload(); c.kind == remote.Unknown && (err != nil || f.held() != f.req.Fingerprint || f.Counts().Writes != 1) {
				t.Fatalf("the repeat did not settle it: %v, %+v", err, f.Counts())
			}
		})
	}
	f := start(t, nil)
	f.SetFaults(kubernetesdouble.Faults{Refusal: "denied: " + base64.StdEncoding.EncodeToString(f.req.Key.Reveal())})
	err := f.upload()
	f.want(err, remote.Terminal, cause.KubernetesRefused)
	if cause.Of(err).Evidence["reason"] != "" {
		t.Fatal("kept a reason that quotes the key")
	}
	if got := plainLine("a\r\n\x1b[31mb " + strings.Repeat("c ", 400)); strings.ContainsAny(got, "\r\n\x1b") || len([]rune(got)) != reasonLimit {
		t.Fatalf("%q", got)
	}
}

func TestSecretWithoutUsableCertificate(t *testing.T) {
	f := empty(t, missingStop)
	f.Put(namespace, secretName, func(_, _, d object) { d[certKey], d[keyKey] = "", "" })
	p, err := f.plan()
	if err != nil || len(p.Places[0].Current) != 1 || p.Places[0].Replaces != "" || !strings.Contains(p.Changes[1], "no certificate") {
		t.Fatalf("plan %+v: %v", p, err)
	}
	f.change.Planned = p.Places[0].Current
	if err := f.upload(); err != nil || f.held() != f.req.Fingerprint {
		t.Fatal(err)
	}
	f.Put(namespace, secretName, func(o, _, _ object) { delete(o, "data") })
	f.planned()
	if err := f.upload(); err != nil || f.held() != f.req.Fingerprint {
		t.Fatal(err)
	}
}

func TestOversizedKeyIsNotParsed(t *testing.T) {
	f := start(t, nil)
	held := f.Object(namespace, secretName)
	key := append(f.Data(namespace, secretName, keyKey), bytes.Repeat([]byte("\n"), maxKeyPEM)...)
	f.Put(namespace, secretName, func(o, _, _ object) {
		o["data"] = held["data"]
		o["data"].(object)[keyKey] = base64.StdEncoding.EncodeToString(key)
	})
	p, err := f.plan()
	if err != nil || len(p.Places[0].Current) != 1 || p.Places[0].Replaces != "" {
		t.Fatalf("plan %+v: %v", p, err)
	}
	f.planned()
	if err := f.upload(); err != nil || f.held() != f.req.Fingerprint {
		t.Fatal(err)
	}
}

func TestInventory(t *testing.T) {
	f := start(t, nil)
	inv, err := f.a.Inventory(t.Context(), f.target)
	if err != nil || len(inv.Places) != 0 || inv.Notice == nil || inv.Notice.Code != cause.KubernetesListNotAllowed {
		t.Fatalf("a refused list is a notice: %+v, %v", inv, err)
	}
	f.Allow(kubernetesdouble.Rule{Verbs: []string{"list"}})
	f.Put(namespace, "settings", func(o, _, _ object) { o["type"] = "Opaque" })
	f.PutCertificate("gateway", "edge-tls", func(_, m, d object) {
		m["annotations"] = object{"cert-manager.io/certificate-name": "edge"}
	})
	inv, err = f.a.Inventory(t.Context(), f.target)
	if err != nil || inv.Notice != nil || len(inv.Places) != 2 || inv.Places[0].Name != "gateway/edge-tls" || inv.Places[0].Managed || inv.Places[0].Cause == nil ||
		inv.Places[1].Binding != bindingOf(place{namespace, secretName}).Key() || !inv.Places[1].Managed {
		t.Fatalf("%+v: %v", inv, err)
	}
	raw, _ := json.Marshal(inv)
	f.clean(string(raw))
	for i := range 520 {
		f.Put("many", fmt.Sprintf("s%03d", i), nil)
	}
	before := f.Counts().Lists
	if inv, err = f.a.Inventory(t.Context(), f.target); err != nil || len(inv.Places) != 500 || inv.Notice == nil || inv.Notice.Code != cause.KubernetesListLimited || f.Counts().Lists != before+5 {
		t.Fatalf("%d places, %+v: %v", len(inv.Places), inv.Notice, err)
	}
	f.SetFaults(kubernetesdouble.Faults{NotKubernetes: true})
	_, err = f.a.Inventory(t.Context(), f.target)
	f.want(err, remote.Terminal, cause.KubernetesAPIUnexpected)
}

func TestAllowlist(t *testing.T) {
	c := &client{}
	for _, r := range []request{
		{method: http.MethodDelete, path: "/api/v1/namespaces/shop/secrets/shop-tls"},
		{method: http.MethodPatch, path: "/api/v1/namespaces/shop/secrets/shop-tls"},
		{method: http.MethodPut, path: "/api/v1/namespaces/shop/secrets"},
		{method: http.MethodGet, path: "/api/v1/namespaces/shop/secrets"},
		{method: http.MethodGet, path: "/api/v1/namespaces/shop/secrets/shop-tls/../other"},
		{method: http.MethodGet, path: "/api/v1/namespaces/shop/secrets/shop-tls\n"},
		{method: http.MethodPost, path: "/api/v1/secrets"},
		{method: http.MethodPost, path: "/api/v1/namespaces/shop/pods"},
		{method: http.MethodPost, path: "/api/v1/namespaces/shop/serviceaccounts/x/token"},
	} {
		if _, _, err := c.call(t.Context(), r); err == nil || !strings.Contains(err.Error(), "allowlist") {
			t.Fatalf("%s %s: %v", r.method, r.path, err)
		}
	}
}

func TestCheckBinding(t *testing.T) {
	valid := bindingOf(place{namespace, "shop.example.test"})
	if err := New().CheckBinding(valid); err != nil {
		t.Fatal(err)
	}
	for _, p := range []map[string]string{
		{},
		{ParamNamespace: namespace},
		{ParamNamespace: "Shop", ParamSecret: secretName},
		{ParamNamespace: "shop/secrets/x", ParamSecret: secretName},
		{ParamNamespace: strings.Repeat("a", 64), ParamSecret: secretName},
		{ParamNamespace: namespace, ParamSecret: "../x"},
		{ParamNamespace: namespace, ParamSecret: "a..b"},
		{ParamNamespace: namespace, ParamSecret: strings.Repeat("a", 254)},
		{ParamNamespace: namespace, ParamSecret: secretName, OptionMissing: "replace"},
		{ParamNamespace: namespace, ParamSecret: secretName, "key": "x"},
	} {
		if New().CheckBinding(adapters.Binding{Kind: KindTLSSecret, Params: p}) == nil {
			t.Fatalf("accepted %v", p)
		}
	}
}

// The role offered to the operator covers what the adapter does and no more.
func TestSnippets(t *testing.T) {
	m := New().Manifest()
	k := m.BindingKinds[0]
	if len(m.Snippets) != 2 || len(k.Snippets) != 2 {
		t.Fatalf("%d and %d snippets", len(m.Snippets), len(k.Snippets))
	}
	for _, s := range k.Snippets {
		create, rules := s.When[OptionMissing] == missingCreate, 1
		if create {
			rules = 2
		}
		if !strings.Contains(s.Text, `resourceNames: ["{secret_name}"]`+"\n    verbs: [\"get\", \"update\"]") ||
			strings.Contains(s.Text, `verbs: ["create"]`) != create || strings.Count(s.Text, "verbs:") != rules {
			t.Fatal(s.Text)
		}
	}
}
