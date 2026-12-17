package archtest

import (
	"go/ast"
	"go/token"
	"strings"
)

const (
	RuleStoreOpen       = "store-open"
	RulePlatformImport  = "platform-import"
	RuleCellResolve     = "cell-resolve"
	RuleSplitActivation = "split-activation"
)

// Reserve writes to the field name, not a particular receiver spelling: options
// can be aliased, embedded or returned by another package. Reads and calls such
// as strings.Split are not activation. Even test helpers must live in _test.go.
func checkSplitActivation(file string, n ast.Node, imports map[string]string, add func(string, token.Pos, string)) {
	const reason = "set app.Options.Split only in _test.go files"
	checkTarget := func(e ast.Expr) {
		for {
			p, ok := e.(*ast.ParenExpr)
			if !ok {
				break
			}
			e = p.X
		}
		if sel, ok := e.(*ast.SelectorExpr); ok && sel.Sel.Name == "Split" {
			add(RuleSplitActivation, sel.Pos(), reason)
		}
	}
	switch x := n.(type) {
	case *ast.KeyValueExpr:
		if id, ok := x.Key.(*ast.Ident); ok && id.Name == "Split" {
			add(RuleSplitActivation, id.Pos(), reason)
		}
	case *ast.AssignStmt:
		for _, lhs := range x.Lhs {
			checkTarget(lhs)
		}
	case *ast.RangeStmt:
		checkTarget(x.Key)
		checkTarget(x.Value)
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			checkTarget(x.X) // a pointer would allow a later indirect write
		}
	case *ast.CompositeLit:
		// A positional Options literal also supplies Split.
		if len(x.Elts) == 0 {
			return
		}
		if _, keyed := x.Elts[0].(*ast.KeyValueExpr); keyed {
			return
		}
		switch typ := x.Type.(type) {
		case *ast.Ident:
			if typ.Name == "Options" && (strings.HasPrefix(file, "internal/app/") || imports["."] == module+"internal/app") {
				add(RuleSplitActivation, x.Pos(), reason)
			}
		case *ast.SelectorExpr:
			if pkg, ok := typ.X.(*ast.Ident); ok && imports[pkg.Name] == module+"internal/app" && typ.Sel.Name == "Options" {
				add(RuleSplitActivation, x.Pos(), reason)
			}
		}
	}
}

// Exceptions name the individual owner, not every file in an administrative
// package. Moving an open or changing its mode requires a fresh review.
type storeOwner struct{ file, function, opener string }

var storeOwners = map[storeOwner]string{
	{"internal/app/cells.go", "openLinked", "OpenExisting"}:                              "own an existing split platform or tenant under its instance lock, without creating or migrating it",
	{"internal/store/store.go", "openSQLite", "sql.Open"}:                                "open the configured SQLite connection",
	{"internal/store/store.go", "OpenMigrationReference", "sql.Open"}:                    "construct the reference schema",
	{"internal/app/app.go", "(*App).buildPlatform", "Open"}:                              "own the combined database under the instance lock",
	{"internal/app/app.go", "proveExistingKey", "OpenReadOnly"}:                          "prove the KEK before any database changes",
	{"cmd/vernimpd/backup.go", "checkExternalBackup", "OpenReadOnly"}:                    "offline backup preflight",
	{"internal/backup/backup.go", "Create", "OpenExisting"}:                              "back up an existing live installation without migrations",
	{"internal/backup/backup.go", "describe", "OpenSnapshot"}:                            "read the backup manifest from the copy",
	{"internal/backup/issuingca.go", "proveIssuingCAKeys", "OpenSnapshot"}:               "verify issuing keys against the snapshot",
	{"internal/backup/restore.go", "proveKey", "OpenSnapshot"}:                           "check the restore key before installation",
	{"internal/backup/restore.go", "markRestore", "OpenExisting"}:                        "mark the restored database",
	{"internal/backup/update.go", "markUpdateRollback", "OpenExisting"}:                  "mark the rolled back database",
	{"internal/installer/native_linux.go", "linuxHost.databaseInstance", "OpenSnapshot"}: "check the copied installation identity",
	{"internal/updater/helper.go", "classifyLive", "OpenReadOnly"}:                       "compare the live head during update recovery",
	{"internal/updater/helper_set.go", "readFile", "OpenReadOnly"}:                       "read roles, instances and the registry of a set before the update",
	{"internal/rehearsal/source.go", "seed", "Open"}:                                     "build an isolated rehearsal source",
	{"internal/rehearsal/rehearsal.go", "inspect", "OpenSnapshot"}:                       "verify the isolated restore",
	{"internal/backup/backup.go", "createArchive", "OpenSnapshot"}:                       "check the file identity, secrets and deletion witnesses of a backup member",
	{"internal/backup/restore.go", "restoreErasures", "OpenExisting"}:                    "apply recorded deletions to the staged database",
	{"internal/backup/restore.go", "ResumeUpdateErasures", "OpenExisting"}:               "finish recorded deletions after an update rollback",
	{"internal/erasure/erasure.go", "ledger.checkCandidate", "OpenReadOnly"}:             "read a database that a restore is about to replace, with its log",
	{"internal/erasure/erasure.go", "ledger.checkCandidate", "OpenSnapshot"}:             "read a database that a restore is about to replace",
}

func installationPackage(p string) bool {
	// The existing internal/store is shared, not a platform store. Reserve
	// the separate namespace before a platform-specific store is introduced.
	for _, root := range []string{"internal/tenancy", "internal/platform", "internal/platformstore", "internal/store/platform"} {
		if p == module+root || strings.HasPrefix(p, module+root+"/") {
			return true
		}
	}
	return false
}

func checkTenancyImport(file, path, local string, pos token.Pos, add func(string, token.Pos, string)) {
	if (path == module+"internal/store" || path == "database/sql") && local == "." {
		add(RuleStoreOpen, pos, "dot import hides database openers")
	}
	if !installationPackage(path) {
		return
	}
	switch file[:strings.LastIndex(file, "/")+1] {
	case "internal/app/", "internal/tenancy/", "internal/edge/": // composition, registry and request boundary
		return
	}
	add(RulePlatformImport, pos, "receive bound dependencies instead of importing "+path)
}

func storeOpener(path, name string) string {
	switch path {
	case module + "internal/store":
		switch name {
		case "Open", "OpenExisting", "OpenReadOnly", "OpenSnapshot":
			return name
		}
	case "database/sql":
		// Check the opener, not just literal drivers: the DSN or driver may
		// be computed and the function itself may be passed as a value.
		if name == "Open" || name == "OpenDB" {
			return "sql." + name
		}
	}
	return ""
}

func ownerName(fn *ast.FuncDecl) string {
	if fn.Recv == nil {
		return fn.Name.Name
	}
	if len(fn.Recv.List) == 1 {
		switch recv := fn.Recv.List[0].Type.(type) {
		case *ast.Ident:
			return recv.Name + "." + fn.Name.Name
		case *ast.StarExpr:
			if id, ok := recv.X.(*ast.Ident); ok {
				return "(*" + id.Name + ")." + fn.Name.Name
			}
		}
	}
	return "" // Unrecognised methods never inherit a free function's exception.
}

// These are the two unrelated Resolve signatures present in the tree. Do
// not exempt all two-argument expressions: Registry method expressions can
// also have two arguments, including when the type is an alias.
func networkResolve(file string, sel *ast.SelectorExpr, argc int, imports map[string]string) bool {
	switch receiver := sel.X.(type) {
	case *ast.Ident:
		if argc == 4 && imports[receiver.Name] == module+"internal/dnsplan" {
			return true
		}
		return argc == 2 && receiver.Name == "g" && (file == "internal/authz/authz.go" || file == "internal/netguard/destination.go")
	case *ast.SelectorExpr:
		switch file {
		case "internal/lifecycle/binding_endpoints.go", "internal/lifecycle/device_addresses.go", "internal/lifecycle/objects.go":
			s, ok := receiver.X.(*ast.Ident)
			return argc == 2 && ok && s.Name == "s" && receiver.Sel.Name == "Guard"
		}
	}
	return false
}

func checkTenancy(file string, src *ast.File, imports map[string]string, add func(string, token.Pos, string)) {
	for _, decl := range src.Decls {
		var name string
		if fn, ok := decl.(*ast.FuncDecl); ok {
			name = ownerName(fn)
		}
		edge := file == "internal/app/app.go" && name == "(*App).RunUntilReload" || file[:strings.LastIndex(file, "/")+1] == "internal/edge/"
		// Inspect references as well as calls, including method values.
		var otherResolve *ast.SelectorExpr
		ast.Inspect(decl, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Resolve" && networkResolve(file, sel, len(x.Args), imports) {
					otherResolve = sel
				}
			case *ast.SelectorExpr:
				if x.Sel.Name == "Resolve" && x != otherResolve && !edge {
					add(RuleCellResolve, x.Pos(), "resolve the cell only at the edge")
				}
				pkg, ok := x.X.(*ast.Ident)
				if ok {
					opener := storeOpener(imports[pkg.Name], x.Sel.Name)
					if opener != "" && storeOwners[storeOwner{file, name, opener}] == "" {
						add(RuleStoreOpen, x.Pos(), "use the bound database instead of "+pkg.Name+"."+x.Sel.Name)
					}
				}
			}
			return true
		})
	}
}
