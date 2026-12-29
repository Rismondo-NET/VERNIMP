package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/builtin"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/acmedns"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/azuredns"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/cloudflare"
	records "github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/recordapi"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/rfc2136"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/route53"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/windowsdns"
)

// shippedDNS is every DNS provider the server command is built with, by the
// constructor the command calls. TestShippedDNSListIsComplete keeps it in step
// with cmd/vernimpd.
var shippedDNS = map[string]func() dnsprovider.Definition{
	"challtestsrv.Definition": challtestsrv.Definition,
	"cloudflare.Definition":   func() dnsprovider.Definition { return cloudflare.Definition("") },
	"recordapi.DigitalOcean":  records.DigitalOcean,
	"recordapi.DNSimple":      records.DNSimple,
	"recordapi.Vultr":         records.Vultr,
	"recordapi.GoogleCloud":   records.GoogleCloud,
	"recordapi.Hetzner":       records.Hetzner,
	"recordapi.IONOS":         records.IONOS,
	"recordapi.OVH":           records.OVH,
	"recordapi.Gandi":         records.Gandi,
	"recordapi.GoDaddy":       records.GoDaddy,
	"recordapi.DeSEC":         records.DeSEC,
	"recordapi.Infomaniak":    records.Infomaniak,
	"recordapi.Linode":        records.Linode,
	"recordapi.Scaleway":      records.Scaleway,
	"recordapi.PowerDNS":      records.PowerDNS,
	"recordapi.Technitium":    records.Technitium,
	"recordapi.Infoblox":      records.Infoblox,
	"recordapi.Webhook":       records.Webhook,
	"recordapi.Netcup":        records.Netcup,
	"recordapi.INWX":          records.INWX,
	"recordapi.Porkbun":       records.Porkbun,
	"recordapi.NameCom":       records.NameCom,
	"recordapi.TransIP":       records.TransIP,
	"recordapi.DNSMadeEasy":   records.DNSMadeEasy,
	"recordapi.DNSPod":        records.DNSPod,
	"recordapi.EasyDNS":       records.EasyDNS,
	"recordapi.Domeneshop":    records.Domeneshop,
	"recordapi.Hostinger":     records.Hostinger,
	"recordapi.Simply":        records.Simply,
	"recordapi.Bunny":         records.Bunny,
	"recordapi.Akamai":        records.Akamai,
	"recordapi.NS1":           records.NS1,
	"recordapi.Oracle":        records.Oracle,
	"recordapi.ClouDNS":       records.ClouDNS,
	"recordapi.Alibaba":       records.Alibaba,
	"rfc2136.Definition":      rfc2136.Definition,
	"acmedns.Definition":      acmedns.Definition,
	"azuredns.Definition":     azuredns.Definition,
	"route53.Definition":      route53.Definition,
	"windowsdns.Definition":   func() dnsprovider.Definition { return windowsdns.Definition(nil) },
}

// registeredIDs reads the IDs from the registries themselves: every adapter
// type builtin wires (also those that need the store, whose constructors only
// allocate) and every shipped DNS provider.
func registeredIDs(t *testing.T) []string {
	t.Helper()
	var ids []string
	for _, m := range builtin.Registry().Manifests() {
		ids = append(ids, m.Type)
	}
	for _, factory := range builtin.Persistent() {
		ids = append(ids, factory(nil).Manifest().Type)
	}
	for _, def := range shippedDNS {
		ids = append(ids, def().ID)
	}
	slices.Sort(ids)
	for i, id := range ids {
		if strings.TrimSpace(id) == "" {
			t.Fatalf("a registry holds an empty ID: %q", ids)
		}
		if i > 0 && ids[i-1] == id {
			t.Fatalf("ID %q is registered twice", id)
		}
	}
	if len(ids) < 2 {
		t.Fatalf("too few registered IDs: %q", ids)
	}
	return ids
}

func TestRegisteredIDsStayOutOfGenericPackages(t *testing.T) {
	t.Parallel()
	found, err := CheckRegistered(os.DirFS("../.."), registeredIDs(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range found {
		t.Error(v)
	}
}

// The server command assembles the DNS registry; a provider added there must
// be read by registeredIDs as well.
func TestShippedDNSListIsComplete(t *testing.T) {
	t.Parallel()
	const path = "../../cmd/vernimpd/main.go"
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var constructors []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "NewRegistry" || !isIdent(sel.X, "dnsprovider") {
			return true
		}
		for _, arg := range call.Args {
			c, ok := arg.(*ast.CallExpr)
			if !ok {
				t.Errorf("%s: expected a DNS provider constructor call", fset.Position(arg.Pos()))
				continue
			}
			sel, _ := c.Fun.(*ast.SelectorExpr)
			if sel == nil {
				t.Errorf("%s: a DNS provider that is not a constructor call", fset.Position(arg.Pos()))
				continue
			}
			pkg, _ := sel.X.(*ast.Ident)
			if pkg == nil {
				t.Errorf("%s: a DNS provider that is not a package constructor", fset.Position(arg.Pos()))
				continue
			}
			constructors = append(constructors, pkg.Name+"."+sel.Sel.Name)
		}
		return true
	})
	if len(constructors) == 0 {
		t.Fatal("cmd/vernimpd builds no DNS registry this test can read")
	}
	for _, c := range constructors {
		if shippedDNS[c] == nil {
			t.Errorf("cmd/vernimpd registers %s, which shippedDNS does not read", c)
		}
	}
	for c := range shippedDNS {
		if !slices.Contains(constructors, c) {
			t.Errorf("shippedDNS reads %s, which cmd/vernimpd no longer registers", c)
		}
	}
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

func TestRegisteredRuleCatchesViolations(t *testing.T) {
	t.Parallel()
	const exceptionFile = "internal/lifecycle/dnstest.go"
	exception := registeredExceptions[exceptionFile][0]
	tree := fstest.MapFS{}
	add := func(path, body string) { tree[path] = &fstest.MapFile{Data: []byte(body)} }
	// Synthetic IDs only; none of them is a real product.
	ids := []string{"zq-alpha", "zqbeta_box", "zq9", "acme-dns"}
	add("internal/engine/branch.go", `package engine
func f(kind string) bool { return kind == "zq-alpha" }`)
	add("internal/deploy/split.go", `package deploy
const k = "zqbeta" + "_box"`)
	add("internal/httpapi/text.go", `package httpapi
var msg = "Refused by ZQ-ALPHA: try again"`)
	add("internal/store/ident.go", `package store
type ZqBetaBoxSlots struct{}`)
	add("internal/lifecycle/short.go", `package lifecycle
var zq9Count = "zq9"`)
	// Allowed: tests, testdata, other packages, word parts and the import path.
	add("internal/engine/branch_test.go", `package engine
var x = "zq-alpha"`)
	add("internal/engine/testdata/x.go", `package x
var x = "zq-alpha"`)
	add("internal/adapters/zqalpha/zqalpha.go", `package zqalpha
const Type = "zq-alpha"`)
	add("internal/acme/words.go", `package acme
import _ "github.com/example/zq-alpha"
var a, b = "xzq-alphax", "zq-alpha2"`)
	// The exception, exactly, passes; the same ID in other words does not.
	add(exceptionFile, "package lifecycle\nvar a = \""+exception+"\" + zone\nvar b = \"no acme-dns here\"")
	found, err := CheckRegistered(tree, ids)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, v := range found {
		if v.Rule != RuleRegistered {
			t.Errorf("rule %q", v.Rule)
		}
		got[v.File]++
	}
	want := map[string]int{
		"internal/engine/branch.go": 1,
		"internal/deploy/split.go":  1,
		"internal/httpapi/text.go":  1,
		"internal/store/ident.go":   1,
		// Only the literal: zq9 is too short to be looked for in identifiers.
		"internal/lifecycle/short.go": 1,
		exceptionFile:                 1,
	}
	for file, n := range want {
		if got[file] != n {
			t.Errorf("%s: %d violations, want %d (%v)", file, got[file], n, found)
		}
	}
	for file := range got {
		if _, ok := want[file]; !ok {
			t.Errorf("%s: unexpected violation (%v)", file, found)
		}
	}

	// An exception that matches nothing any more is reported.
	stale := fstest.MapFS{exceptionFile: &fstest.MapFile{Data: []byte("package lifecycle\nvar a = \"fine\"")}}
	found, err = CheckRegistered(stale, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || !strings.Contains(found[0].What, "no longer matches") {
		t.Errorf("stale exception: %v", found)
	}
}
