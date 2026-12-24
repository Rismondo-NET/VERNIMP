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

// The server that the Windows worker tests start as a process of its own needs a
// tenant. It is a program: nothing can import it, unlike a helper, and
// RuleShipped keeps internal/testutil out of the shipped commands.
func testServerActivation(path string, file *ast.File) bool {
	return path == "internal/testutil/windowsworkerfixture/tenants.go" && file.Name.Name == "main"
}

// Only the direct, constant assignment in TenantLaunch.Serve immediately
// before l.open may select a supervised generation. No helper, closure,
// configuration value or other write in the same file gets this exception.
func supervisedActivation(path string, file *ast.File) ast.Node {
	if path != "internal/app/tenant_service.go" {
		return nil
	}
	ident := func(e ast.Expr, name string) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == name
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Serve" || fn.Body == nil || fn.Recv == nil || len(fn.Recv.List) != 1 ||
			!ident(fn.Recv.List[0].Type, "TenantLaunch") {
			continue
		}
		for i, stmt := range fn.Body.List {
			set, ok := stmt.(*ast.AssignStmt)
			if !ok || set.Tok != token.ASSIGN || len(set.Lhs) != 1 || len(set.Rhs) != 1 || !ident(set.Rhs[0], "true") || i+1 >= len(fn.Body.List) {
				continue
			}
			field, ok := set.Lhs[0].(*ast.SelectorExpr)
			if !ok || !ident(field.X, "opt") || field.Sel.Name != "Split" {
				continue
			}
			next, ok := fn.Body.List[i+1].(*ast.AssignStmt)
			if !ok || next.Tok != token.DEFINE || len(next.Rhs) != 1 {
				continue
			}
			call, ok := next.Rhs[0].(*ast.CallExpr)
			if !ok || len(call.Args) != 3 || !ident(call.Args[0], "ctx") || !ident(call.Args[1], "cfg") || !ident(call.Args[2], "opt") {
				continue
			}
			open, ok := call.Fun.(*ast.SelectorExpr)
			if ok && ident(open.X, "l") && open.Sel.Name == "open" {
				return set
			}
		}
	}
	return nil
}

// Reserve writes to the field name, not a particular receiver spelling: options
// can be aliased, embedded or returned by another package. Reads and calls such
// as strings.Split are not activation. Even test helpers must live in _test.go.
func checkSplitActivation(file string, n ast.Node, imports map[string]string, add func(string, token.Pos, string)) {
	const reason = "set app.Options.Split only in TenantLaunch.Serve or _test.go files"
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
	{"internal/store/live_guard.go", "OpenGuardedExisting", "sql.OpenDB"}:                  "dedicated connection hooks for each supervised database writer",
	{"internal/app/cells.go", "openLinked", "OpenGuardedExisting"}:                         "invalidate idle recovery evidence before committing to the supervised database under its instance lock",
	{"internal/app/tenant_recover.go", "checkpointImage", "OpenExisting"}:                  "verify crash copies and checkpoint matching originals under offline locks",
	{"internal/app/tenant_crash.go", "(*tenantCheck).open", "OpenReadOnly"}:                "verify the committed pages of an interrupted run under all installation locks without changing them",
	{"internal/app/tenant_crash.go", "(*tenantCheck).open", "OpenSnapshot"}:                "verify closed files under all installation locks before a start",
	{"internal/app/tenant_crash.go", "(*tenantCheck).settle", "OpenExisting"}:              "close the write-ahead log of a database that passed every check, under its instance lock",
	{"internal/app/split_stage.go", "stagePlatform", "Open"}:                               "initialize an exclusively reserved offline platform skeleton, never open the source for writing",
	{"internal/app/split_stage.go", "verifyStagedPlatform", "OpenReadOnly"}:                "verify the unpublished platform after writer close under its existing offline lock",
	{"internal/app/tenant_provision.go", "initializeTenantCell", "Open"}:                   "initialize only an exclusively created generation under its offline lock before platform publication",
	{"internal/app/cells.go", "openLinked", "OpenExisting"}:                                "own an existing split platform or tenant under its instance lock, without creating or migrating it",
	{"internal/store/store.go", "openSQLite", "sql.OpenDB"}:                                "open the configured SQLite connection",
	{"internal/store/store.go", "OpenMigrationReference", "sql.Open"}:                      "construct the reference schema",
	{"internal/app/app.go", "openCombined", "Open"}:                                        "create the combined database for init, under the instance lock",
	{"internal/app/app.go", "openCombined", "OpenUpgrading"}:                               "own the existing combined database under the instance lock, without ever creating it",
	{"internal/app/settings_show.go", "savedSettings", "OpenReadOnly"}:                     "show the saved server settings beside the running service without changing them",
	{"internal/app/settings_show.go", "savedSettings", "OpenSnapshot"}:                     "show the saved server settings of a stopped service without leaving files beside its database",
	{"internal/app/app.go", "proveExistingKey", "OpenReadOnly"}:                            "prove the KEK before any database changes",
	{"internal/app/split_inspect.go", "inspectCombined", "OpenReadOnly"}:                   "inspect an existing combined source under its offline lock without migrations or repair",
	{"internal/app/split_local_review.go", "splitLocalReview.readSource", "OpenReadOnly"}:  "inspect the stopped source before login and recheck the session and preview under its offline lock",
	{"internal/app/split_local_prepare.go", "splitLocalReview.withWriter", "OpenExisting"}: "admit and prepare the reviewed, locked original through separate writer lifetimes",
	{"internal/app/split_backup.go", "splitBackupAttempt.withSource", "OpenReadOnly"}:      "verify the combined source and named administrator in fresh offline snapshots before and after backup",
	{"internal/app/split_restart.go", "splitRestartPaths.checkProposal", "OpenReadOnly"}:   "compare the precommit activation and predecessor on independently pinned paths under the offline supervisor",
	{"internal/app/split_resume.go", "splitStop.verifyStopped", "OpenSnapshot"}:            "verify independently retained, checkpointed files under all installation locks before consuming the supervisor record",
	{"internal/app/tenant_runtime.go", "(*App).followPin", "OpenSnapshot"}:                 "read the head of a tenant whose opening failed after its first write, from closed files under the lock it still holds",
	{"internal/app/tenant_state.go", "(*App).readClosedTenant", "OpenSnapshot"}:            "count certificates and work of a tenant that is not open, read-only and only from closed files",
	{"internal/app/split_stop.go", "(*App).stoppedSuspension", "OpenSnapshot"}:             "verify a suspended cell under its existing offline lock against its retained closed-file hashes before clean stop",
	{"internal/app/split_completed.go", "splitBackupAttempt.readPair", "OpenReadOnly"}:     "reopen only the pinned original and canonical platform under caller-held offline locks for terminal verification",

	{"internal/app/split_worker.go", "splitBackupAttempt.flipOriginal", "OpenReadOnly"}:         "keep a verified staged platform snapshot open across the original role change under both offline locks",
	{"internal/app/split_worker.go", "splitBackupAttempt.writeFlip", "OpenExisting"}:            "change only the existing original inside the supervised offline transaction",
	{"internal/app/split_confirm.go", "(*splitWriterExit).confirmFlip", "OpenReadOnly"}:         "independently verify the committed original and staged platform under both offline locks",
	{"internal/app/split_compact.go", "splitBackupAttempt.checkCompactSources", "OpenReadOnly"}: "check the original and staged platform under offline locks before and after compaction",
	{"internal/app/split_compact.go", "splitBackupAttempt.compactOriginal", "OpenExisting"}:     "compact only the existing original cell after a fresh offline reservation",
	{"internal/app/split_publish.go", "splitBackupAttempt.readPreparing", "OpenReadOnly"}:       "verify the staged and canonical platform copies under offline locks prior to activation",

	{"internal/app/split_finish.go", "(*splitPublication).activate", "OpenExisting"}:   "activate the just-confirmed canonical platform while retaining its publication lock",
	{"internal/app/split_finish.go", "(*splitPublication).readActive", "OpenReadOnly"}: "verify the canonical activation independently before anchor, cell commit and final readback",
	{"internal/app/split_finish.go", "(*splitPublication).complete", "OpenExisting"}:   "finish the pinned original only within a verified live activation snapshot",
	{"internal/app/split_finish.go", "(*splitPublication).anchorCell", "OpenReadOnly"}: "verify the committed original before its terminal anchor under continuous offline locks",

	{"internal/app/tenant_directory_offline.go", "directoryRecovery.inspect", "OpenReadOnly"}: "inspect platform and bound generations only under the complete offline lock set",
	{"internal/app/tenant_directory_guest.go", "openGuestReader", "OpenReadOnly"}:             "fresh guest checks under admission and publication fences on pinned platform or cell files",

	{"cmd/vernimpd/backup.go", "checkExternalBackup", "OpenReadOnly"}:                    "offline backup preflight",
	{"internal/backup/upgrade_copies.go", "migrateCopy", "OpenUpgrading"}:                "migrate an authenticated offline copy under the supervisor lock",
	{"internal/backup/upgrade_copies.go", "inspectCopy", "OpenSnapshot"}:                 "verify a closed offline copy before and after the schema step",
	{"internal/backup/backup.go", "Create", "OpenExisting"}:                              "back up an existing live installation without migrations",
	{"internal/backup/backup.go", "describe", "OpenSnapshot"}:                            "read the backup manifest from the copy",
	{"internal/backup/issuingca.go", "proveIssuingCAKeys", "OpenSnapshot"}:               "verify issuing keys against the snapshot",
	{"internal/backup/restore.go", "proveKey", "OpenSnapshot"}:                           "check the restore key before installation",
	{"internal/app/installation_backup.go", "(*App).backupInstallation", "OpenSnapshot"}: "back up the closed file of a suspended tenant without changing it, under the tenant's lifecycle lock",
	{"internal/app/tenant_restored.go", "InstallationRestore.start", "OpenReadOnly"}:     "read the restore entry of databases just built in the private folder of an offline restore",
	{"internal/backup/installation_set.go", "(*publication).snapshot", "OpenExisting"}:   "copy a bound database of the running service through a connection that may use VACUUM INTO",
	{"internal/backup/restore_set.go", "RestoreSet", "OpenExisting"}:                     "hold the restored platform while its tenants are checked against it, in the private folder of an offline restore",
	{"internal/backup/restore_set.go", "restoreMember", "OpenExisting"}:                  "check the restored tenant's secrets in the private folder of an offline restore",
	{"internal/backup/restore.go", "markRestore", "OpenExisting"}:                        "mark the restored database",
	{"internal/backup/update.go", "markUpdateRollback", "OpenExisting"}:                  "mark the rolled back database",
	{"internal/installer/restore.go", "readInstance", "OpenSnapshot"}:                    "check the copied installation identity",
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
		case "Open", "OpenUpgrading", "OpenExisting", "OpenGuardedExisting", "OpenReadOnly", "OpenSnapshot":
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
		case "internal/lifecycle/binding_endpoints.go", "internal/lifecycle/device_addresses.go", "internal/lifecycle/objects.go", "internal/lifecycle/tenant_networks.go":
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
