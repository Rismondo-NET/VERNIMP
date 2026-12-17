package archtest

import (
	"go/ast"
	"go/token"
	"strings"
)

const (
	RuleStoreOpen      = "store-open"
	RulePlatformImport = "platform-import"
	RuleCellResolve    = "cell-resolve"
)

// Exceptions name the individual owner, not every file in an administrative
// package. Moving an open or changing its mode requires a fresh review.
type storeOwner struct{ file, function, opener string }

var storeOwners = map[storeOwner]string{
	{"internal/app/app.go", "buildPlatform", "Open"}:                           "own the combined database under the instance lock",
	{"internal/app/app.go", "proveExistingKey", "OpenReadOnly"}:                "prove the KEK before any database changes",
	{"cmd/vernimpd/backup.go", "checkExternalBackup", "OpenReadOnly"}:          "offline backup preflight",
	{"internal/backup/backup.go", "Create", "OpenExisting"}:                    "back up an existing live installation without migrations",
	{"internal/backup/backup.go", "describe", "OpenSnapshot"}:                  "read the backup manifest from the copy",
	{"internal/backup/backup.go", "createArchive", "OpenSnapshot"}:             "check the file identity, secrets and deletion witnesses of a backup member",
	{"internal/backup/issuingca.go", "proveIssuingCAKeys", "OpenSnapshot"}:     "verify issuing keys against the snapshot",
	{"internal/backup/restore.go", "proveKey", "OpenSnapshot"}:                 "check the restore key before installation",
	{"internal/backup/backup.go", "Create", "OpenSnapshot"}:                    "read the deletions the snapshot witnesses",
	{"internal/backup/restore.go", "restoreErasures", "OpenExisting"}:          "apply recorded deletions to the staged database",
	{"internal/backup/restore.go", "ResumeUpdateErasures", "OpenExisting"}:     "finish recorded deletions after an update rollback",
	{"internal/backup/restore.go", "markRestore", "OpenExisting"}:              "mark the restored database",
	{"internal/backup/update.go", "markUpdateRollback", "OpenExisting"}:        "mark the rolled back database",
	{"internal/installer/native_linux.go", "databaseInstance", "OpenSnapshot"}: "check the copied installation identity",
	{"internal/erasure/erasure.go", "checkCandidate", "OpenReadOnly"}:          "read a database that a restore is about to replace, with its log",
	{"internal/erasure/erasure.go", "checkCandidate", "OpenSnapshot"}:          "read a database that a restore is about to replace",
	{"internal/updater/helper.go", "classifyLive", "OpenReadOnly"}:             "compare the live head during update recovery",
	{"internal/rehearsal/source.go", "seed", "Open"}:                           "build an isolated rehearsal source",
	{"internal/rehearsal/rehearsal.go", "inspect", "OpenSnapshot"}:             "verify the isolated restore",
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
	if path == module+"internal/store" && local == "." {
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

func storeOpener(name string) bool {
	switch name {
	case "Open", "OpenExisting", "OpenReadOnly", "OpenSnapshot":
		return true
	}
	return false
}

// These are the two unrelated Resolve signatures present in the tree. Do
// not exempt all two-argument expressions: Registry method expressions can
// also have two arguments, including when the type is an alias.
func networkResolve(sel *ast.SelectorExpr, argc int, imports map[string]string) bool {
	switch receiver := sel.X.(type) {
	case *ast.Ident:
		return argc == 4 && imports[receiver.Name] == module+"internal/dnsplan" || argc == 2 && receiver.Name == "g"
	case *ast.SelectorExpr:
		return argc == 2 && receiver.Sel.Name == "Guard"
	}
	return false
}

func checkTenancy(file string, src *ast.File, imports map[string]string, add func(string, token.Pos, string)) {
	for _, decl := range src.Decls {
		var name string
		if fn, ok := decl.(*ast.FuncDecl); ok {
			name = fn.Name.Name
		}
		edge := file == "internal/app/app.go" && name == "RunUntilReload" || file[:strings.LastIndex(file, "/")+1] == "internal/edge/"
		// Inspect references as well as calls, including method values.
		var otherResolve *ast.SelectorExpr
		ast.Inspect(decl, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Resolve" && networkResolve(sel, len(x.Args), imports) {
					otherResolve = sel
				}
			case *ast.SelectorExpr:
				if x.Sel.Name == "Resolve" && x != otherResolve && !edge {
					add(RuleCellResolve, x.Pos(), "resolve the cell only at the edge")
				}
				pkg, ok := x.X.(*ast.Ident)
				if ok && imports[pkg.Name] == module+"internal/store" && storeOpener(x.Sel.Name) &&
					file != "internal/tenancy/registry.go" && storeOwners[storeOwner{file, name, x.Sel.Name}] == "" {
					add(RuleStoreOpen, x.Pos(), "use the bound database instead of store."+x.Sel.Name)
				}
			}
			return true
		})
	}
}
