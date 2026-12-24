package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

func TestReviewedBoundaryBypasses(t *testing.T) {
	checkBoundary(t, RuleCellResolve, map[string]string{
		"internal/app/monitoring.go":   `type g interface { Resolve(ID) }; func f(){g.Resolve(r,id)}`,
		"internal/tenancy/registry.go": `func f(){pkg.Guard.Resolve(r,id)}`,
	}, nil)
	const db = "import db \"" + module + "internal/store\"\n"
	checkBoundary(t, RuleStoreOpen, map[string]string{
		"internal/lifecycle/raw.go":       `import raw "database/sql"; func f(){raw.Open("sqlite",path)}`,
		"internal/lifecycle/connector.go": `import "database/sql"; func f(){sql.OpenDB(c)}`,
		"internal/lifecycle/dot.go":       `import . "database/sql"; func f(){Open("sqlite",path)}`,
		"internal/app/app.go":             db + `func (decoy) buildPlatform(){db.Open(ctx,path)}`,
		"internal/tenancy/registry.go":    db + `func helper(){db.Open(ctx,path)}`,
	}, map[string]string{
		"internal/store/store.go": `import "database/sql";func openSQLite(){sql.Open("sqlite",dsn)}`,
	})
}

func TestTenancyBoundaries(t *testing.T) {
	clean(t, RuleStoreOpen, RulePlatformImport, RuleCellResolve)
}

// TestTenancyBoundaries checks openers against the reviewed list. Check the
// reverse too, without modifying the shared list used by other tests.
func TestEveryStoreOwnerStillUsesItsOpener(t *testing.T) {
	root := os.DirFS("../..")
	files := make(map[string]bool)
	used := make(map[storeOwner]bool)
	for owner := range storeOwners {
		file := owner.file
		if files[file] || strings.HasSuffix(file, "_test.go") || strings.HasPrefix(file, "internal/testutil/") {
			continue
		}
		files[file] = true
		src, err := fs.ReadFile(root, file)
		if err != nil {
			t.Error(err)
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		imports := make(map[string]string)
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			local := path.Base(p)
			if imp.Name != nil {
				local = imp.Name.Name
			}
			imports[local] = p
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			for sel := range ast.Preorder(fn) {
				x, ok := sel.(*ast.SelectorExpr)
				if !ok {
					continue
				}
				if pkg, ok := x.X.(*ast.Ident); ok {
					if opener := storeOpener(imports[pkg.Name], x.Sel.Name); opener != "" {
						used[storeOwner{file, ownerName(fn), opener}] = true
					}
				}
			}
		}
	}
	for owner := range storeOwners {
		if !used[owner] {
			t.Errorf("stale store owner: %s %s no longer uses %s", owner.file, owner.function, owner.opener)
		}
	}
}

func checkBoundary(t *testing.T, rule string, bad, good map[string]string) {
	t.Helper()
	tree := fstest.MapFS{}
	var want []string
	for path, src := range bad {
		tree[path] = &fstest.MapFile{Data: []byte("package fixture\n" + src)}
		want = append(want, path)
	}
	for path, src := range good {
		tree[path] = &fstest.MapFile{Data: []byte("package fixture\n" + src)}
	}
	found, err := Check(tree)
	if err != nil {
		t.Fatal(err)
	}
	if broken := rules(t, found, RuleUnparsed); len(broken) != 0 {
		t.Fatalf("unparsed fixtures: %v", broken)
	}
	slices.Sort(want)
	if got := rules(t, found, rule); !slices.Equal(got, want) {
		t.Errorf("%s reported %v, want %v", rule, got, want)
	}
}

func TestSplitActivationRequiresSupervisor(t *testing.T) {
	clean(t, RuleSplitActivation)
	const path = "internal/app/tenant_service.go"
	const start = "func (l TenantLaunch) Serve(){ "
	const open = "; a, err := l.open(ctx,cfg,opt) }"
	for _, bad := range []string{
		start + "opt.Split = cfg.Flag" + open,
		start + "opt.Split = true; serve()" + open,
		start + "opt.Split = true; opt.Split = true" + open,
		start + "func(){ opt.Split = true" + open + "() }",
		"func (l Other) Serve(){ opt.Split = true" + open,
		"func (l TenantLaunch) Other(){ opt.Split = true" + open,
	} {
		checkBoundary(t, RuleSplitActivation, map[string]string{path: bad}, nil)
	}
	const appImport = `import a "` + module + `internal/app"; `
	checkBoundary(t, RuleSplitActivation, map[string]string{
		"cmd/server/literal.go":       appImport + `var opt = a.Options{Split: enabled}`,
		"internal/app/positional.go":  `var opt = Options{true, clock}`,
		"cmd/server/positional.go":    appImport + `var opt = a.Options{true, clock}`,
		"internal/testutil/helper.go": `func f(){ opt.Split = true }`,
		"internal/app/multiple.go":    `func f(){ _, (opt.Split) = values() }`,
		"internal/app/indirect.go":    `var p = &opt.Split`,
		"internal/app/range.go":       `func f(){ for _, opt.Split = range flags {} }`,
	}, map[string]string{
		"internal/app/app.go":        `func f(){ if opt.Split { start() } }`,
		path:                         start + "opt.Split = true" + open,
		"cmd/server/main.go":         appImport + `var opt = a.Options{Clock: clock}`,
		"internal/app/text.go":       `func f(){ strings.Split("Split: true", ":") }`,
		"internal/app/cells_test.go": `func f(){ opt.Split = true }`,
		"internal/e2e/cells_test.go": appImport + `var opt = a.Options{Split: true}`,
	})
}

// The exception is one program, not its directory and not a package that others can import.
func TestSplitActivationOfTheWorkerTestServer(t *testing.T) {
	const file, set = "internal/testutil/windowsworkerfixture/tenants.go", `func f(){ opt.Split = true }`
	for path, want := range map[string]struct {
		pkg   string
		found bool
	}{
		file: {"main", false},
		"internal/testutil/windowsworkerfixture/other.go": {"main", true},
		"cmd/vernimpd/tenants.go":                         {"main", true},
	} {
		found, err := Check(fstest.MapFS{path: {Data: []byte("package " + want.pkg + "\n" + set)}})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(rules(t, found, RuleSplitActivation)) != 0; got != want.found {
			t.Errorf("%s: reported %v, want %v", path, got, want.found)
		}
	}
	checkBoundary(t, RuleSplitActivation, map[string]string{file: set}, nil) // the same file as a package
}

func TestStoreOpenBoundary(t *testing.T) {
	const db = "import db \"" + module + "internal/store\"\n"
	checkBoundary(t, RuleStoreOpen, map[string]string{
		"internal/issuer/open.go":       db + `func open(){ db.Open(ctx, path) }`,
		"internal/issuer/existing.go":   db + `var acquire = db.OpenExisting`,
		"internal/issuer/readonly.go":   db + `func read(){ db.OpenReadOnly(ctx, path) }`,
		"internal/issuer/snapshot.go":   db + `var snapshot = db.OpenSnapshot`,
		"internal/issuer/dot.go":        `import . "` + module + `internal/store"; var open = Open`,
		"internal/app/app.go":           db + `func proveExistingKey(){ db.Open(ctx, path) }`,
		"internal/app/split_publish.go": db + `func (a splitBackupAttempt) readPreparing(){ db.OpenExisting(ctx, path) }`,
		"internal/backup/restore.go":    db + `func newPath(){ db.OpenSnapshot(ctx, path) }`,
		"internal/tenancy/registry.go":  db + `var open = db.Open`,
	}, map[string]string{
		"internal/backup/backup.go":            db + `func Create(){ db.OpenExisting(ctx, path) }`,
		"internal/issuer/work.go":              db + `func work(){ db.GetTeam(ctx, q, id) }`,
		"internal/issuer/file.go":              `import "os"; var open = os.Open`,
		"internal/issuer/work_test.go":         db + `var open = db.Open`,
		"internal/testutil/dbfixture/fresh.go": db + `var open = db.Open`,
	})
	const restart = "internal/app/split_restart.go"
	const resume = "internal/app/split_resume.go"
	const stop = "internal/app/split_stop.go"
	checkBoundary(t, RuleStoreOpen, map[string]string{
		stop: db + `func (a *App) stoppedSuspension(){ db.OpenExisting(ctx, path) }`,
	}, nil)
	checkBoundary(t, RuleStoreOpen, map[string]string{
		stop: db + `func (a *App) stopMigrated(){ db.OpenSnapshot(ctx, path) }`,
	}, nil)
	checkBoundary(t, RuleStoreOpen, nil, map[string]string{
		stop: db + `func (a *App) stoppedSuspension(){ db.OpenSnapshot(ctx, path) }`,
	})
	const state, runtime = "internal/app/tenant_state.go", "internal/app/tenant_runtime.go"
	checkBoundary(t, RuleStoreOpen, map[string]string{
		state:   db + `func (a *App) readClosedTenant(){ db.OpenExisting(ctx, path) }`,
		runtime: db + `func (a *App) reopenAfterUndo(){ db.OpenSnapshot(ctx, path) }`,
	}, map[string]string{})
	checkBoundary(t, RuleStoreOpen, nil, map[string]string{
		state:   db + `func (a *App) readClosedTenant(){ db.OpenSnapshot(ctx, path) }`,
		runtime: db + `func (a *App) followPin(){ db.OpenSnapshot(ctx, path) }`,
	})
	checkBoundary(t, RuleStoreOpen, map[string]string{
		resume: db + `func (s splitStop) verifyStopped(){ db.OpenExisting(ctx, path) }`,
	}, nil)
	checkBoundary(t, RuleStoreOpen, nil, map[string]string{
		resume: db + `func (s splitStop) verifyStopped(){ db.OpenSnapshot(ctx, path) }`,
	})
	checkBoundary(t, RuleStoreOpen, map[string]string{
		restart: db + `func (p splitRestartPaths) checkProposal(){ db.OpenExisting(ctx, path) }`,
	}, nil)
	checkBoundary(t, RuleStoreOpen, nil, map[string]string{
		restart: db + `func (p splitRestartPaths) checkProposal(){ db.OpenReadOnly(ctx, path) }`,
	})
	const confirm = "internal/app/split_confirm.go"
	checkBoundary(t, RuleStoreOpen, map[string]string{
		confirm: db + `func (o *splitWriterExit) confirmFlip(){ db.OpenExisting(ctx, path) }`,
	}, nil)
	checkBoundary(t, RuleStoreOpen, map[string]string{
		confirm: db + `func (o splitPreparedObservation) confirmFlip(){ db.OpenReadOnly(ctx, path) }`,
	}, nil)
	checkBoundary(t, RuleStoreOpen, nil, map[string]string{
		confirm: db + `func (o *splitWriterExit) confirmFlip(){ db.OpenReadOnly(ctx, path) }`,
	})
	const worker = "internal/app/split_worker.go"
	for _, call := range []string{
		"(a splitBackupAttempt) flipOriginal(){ db.OpenExisting(ctx, path) }",
		"(a splitBackupAttempt) writeFlip(){ db.Open(ctx, path) }",
		"(a splitBackupAttempt) writeFlip(){ db.OpenReadOnly(ctx, path) }",
		"(a other) writeFlip(){ db.OpenExisting(ctx, path) }",
		"(a other) flipOriginal(){ db.OpenReadOnly(ctx, path) }",
	} {
		checkBoundary(t, RuleStoreOpen, map[string]string{worker: db + "func " + call}, nil)
	}
	checkBoundary(t, RuleStoreOpen, nil, map[string]string{worker: db + `
		func (a splitBackupAttempt) flipOriginal(){ db.OpenReadOnly(ctx, path) }
		func (a splitBackupAttempt) writeFlip(){ db.OpenExisting(ctx, path) }`})
	const compact = "internal/app/split_compact.go"
	for _, call := range []string{
		"compactOriginal(){ db.Open(ctx, path) }",
		"checkCompactSources(){ db.OpenExisting(ctx, path) }",
		"other(){ db.OpenReadOnly(ctx, path) }",
	} {
		checkBoundary(t, RuleStoreOpen, map[string]string{compact: db + "func (a splitBackupAttempt) " + call}, nil)
	}
	checkBoundary(t, RuleStoreOpen, nil, map[string]string{compact: db + `
		func (a splitBackupAttempt) compactOriginal(){ db.OpenExisting(ctx, path) }
		func (a splitBackupAttempt) checkCompactSources(){ db.OpenReadOnly(ctx, path) }`})
}

func TestPlatformImportBoundary(t *testing.T) {
	const registry = `import reg "` + module + `internal/tenancy"`
	checkBoundary(t, RulePlatformImport, map[string]string{
		"internal/engine/job.go":        registry,
		"internal/httpapi/handler.go":   `import _ "` + module + `internal/platform/store"`,
		"internal/lifecycle/service.go": `import . "` + module + `internal/platformstore"`,
		"internal/issuer/issue.go":      `import "` + module + `internal/store/platform"`,
		"internal/app/tenant/task.go":   `import "` + module + `internal/tenancy/registry"`,
	}, map[string]string{
		"internal/app/wire.go":          registry,
		"internal/edge/dispatch.go":     registry,
		"internal/tenancy/registry.go":  `import "` + module + `internal/platform/store"`,
		"internal/lifecycle/op.go":      `import "` + module + `internal/store"`,
		"internal/lifecycle/op_test.go": registry,
	})
}

func TestCellResolveBoundary(t *testing.T) {
	checkBoundary(t, RuleCellResolve, map[string]string{
		"internal/engine/job.go":       `func run(){ services.cells.Resolve(id) }`,
		"internal/app/background.go":   `var lookup = r.Resolve`,
		"internal/tenancy/registry.go": `func inner(){ r.Resolve(id) }`,
		"internal/issuer/issue.go":     `func act(){ (*reg.Registry).Resolve(r, id) }`,
		"internal/edgecase/task.go":    `func act(){ registry().Resolve(id) }`,
		"internal/edge/sub/task.go":    `func act(){ Alias.Resolve(r, id) }`,
	}, map[string]string{
		"internal/app/app.go":               `func (a *App) RunUntilReload(){ a.registry.Resolve(id) }`,
		"internal/edge/dispatch.go":         `func route(){ r.Resolve(id) }`,
		"internal/issuer/plan.go":           `import plan "` + module + `internal/dnsplan"; func check(){ plan.Resolve(ctx, names, ps, cn) }`,
		"internal/lifecycle/objects.go":     `func check(){s.Guard.Resolve(ctx,host)}`,
		"internal/authz/authz.go":           `func check(){g.Resolve(ctx,host)}`,
		"internal/netguard/guard.go":        `func (g *Guard) Resolve(ctx C, host string) {}`,
		"internal/tenancy/registry_test.go": `func test(){ r.Resolve(id) }`,
	})
}
