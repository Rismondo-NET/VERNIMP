// Package archtest checks the repository rules that the compiler cannot: the one
// clock, no skipped tests, the data-driven core, where targets are written and
// where TLS verification is replaced. Its tests run them on this repository and
// on a deliberately broken tree.
package archtest

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const module = "github.com/Rismondo-NET/VERNIMP/"

// Violation is one broken rule.
type Violation struct {
	Rule, File string
	Line       int
	What       string
}

func (v Violation) String() string {
	return fmt.Sprintf("%s: %s:%d: %s", v.Rule, v.File, v.Line, v.What)
}

// Rules.
const (
	RuleClock    = "clock"
	RuleSkip     = "no-skip"
	RuleArch     = "architecture"
	RuleWrites   = "write-location"
	RuleTLS      = "tls-verification"
	RuleExec     = "no-subprocess"
	RuleUnparsed = "unparsed"
	// RuleTestSeam keeps the loopback seam of the tests out of product code: it
	// lets production objects reach doubles on loopback, so nothing but the
	// network guard, the environment rules and the application's options may name
	// it, and it is never a configuration key.
	RuleTestSeam = "test-seam"
	// RuleEntry keeps the HTTP handlers thin: they change nothing except through
	// lifecycle.Acting, where the role, the production approval and the rules of
	// a retry or a rollback are applied once. A handler that calls an action of
	// the service, the engine or the deployer directly, or writes to the store,
	// would be a route that applies those rules by itself, and routes diverge.
	RuleEntry = "single-entry"
	// RuleRouteScope requires an explicit classification (scope and source) at
	// each route, agent action, protocol entry and MCP tool, and refuses HTTP
	// servers, muxes and pattern registrations outside the classified places
	// (route_scope.go). The inventory test in internal/httpapi checks the values.
	RuleRouteScope = "route-scope"
	// RuleShipped keeps the test doubles and the development server out of what is
	// installed: no package a shipped command reaches, however indirectly, may
	// import them. They hold fake directories and CAs, and a guard that lets
	// production objects reach loopback.
	RuleShipped = "shipped-code"
)

// devCommand is the one command that is not shipped. Every other directory of
// cmd/ is, so that a new command is held to RuleShipped without being listed.
const devCommand = "cmd/vernimp-devserver"

// notShipped are the packages, with everything below them, that RuleShipped keeps
// out of the shipped commands.
var notShipped = []string{"internal/testutil", "internal/devserver"}

// handlerReads is what a handler may use of the service without going through
// Acting: the reads. A name here is a decision that it changes nothing; a member
// that is not named is refused, so that a new action cannot be called from a
// handler until it has been put behind Acting.
var handlerReads = map[string][]string{
	"As": nil, "DB": nil, "Clock": nil, "ConnectionPins": nil, "WhatApproval": nil, "ScopeOf": nil, "PlanDNS": nil, "DNSCheck": nil,
	"RollbackAvailable": nil, "DeploymentRollbackAvailable": nil, "Policy": nil, "ConnectionPreparedCertificate": nil, "UpdateView": nil, "HeldExpiryWarnings": nil, "UnmanagedHostCertificate": nil, "CertificateWarnings": nil, "WarningOptions": nil, "HostCertificateStates": nil, "SelfRenewingServices": nil, "QuietComputers": nil, "CheckUpdateAllowed": nil, "UpdatePending": nil, "UpdateDrained": nil, "CheckUpdateRequest": nil,
	"DNSDraft": nil, "PreviewStanding": nil, "RenewalPlan": nil, "RenewalApprovals": nil, "RenewalPlanForReport": nil, "RenewalPlansForReport": nil, "CustomerReportSource": nil, "CustomerReport": nil, "ReportFiles": nil,
	"IssueRecovery": nil, "CurrentIssueJob": nil, "RenewalHold": nil, "ClosableOrders": nil, "RedeliveryStatus": nil, "RedeliveryStatusFrom": nil, "RedeliveryFacts": nil, "HeldDeliveries": nil, "DeliveryApproved": nil, "RenewalApproved": nil, "FirstDeliveryStep": nil,
	"CheckOrderNames":         nil, // Compares names with the stored rules of the CA.
	"RepairNeedsApproval":     nil, // Asks WhatApproval for one job.
	"ApprovalDeliveryNotices": nil, // Reads the last inspection for a review.
	"BlackoutEffects":         nil, // What waits for a period, calculated from stored facts.
	"DraftBlackout":           nil, // Checks a period without saving it.
	"NextLiveChecks":          nil, // When managedChecks are due; it asks no host and schedules nothing.
	"AgentConsoleURL":         nil,
	// DeliveryRetireAvailable answers whether a stopped delivery could be
	// retired; it runs the same SELECTs as the refusal of RetireDelivery
	// (lifecycle.retireBlocker, store.GetDeliveryRetireFacts) and writes nothing.
	"DeliveryRetireAvailable": nil,
	"DeliveryStopReason":      nil, // Same read-only checks, with the stop policy.
	// CheckCAProfile answers whether the scheduler would order from a CA.
	"Environments": {"CheckCAProfile"},
	"Adapters":     {"Get", "Manifests"}, "DNS": {"Definitions"}, "Engine": {"Job", "Jobs", "JobsAt", "Steps"},
	// Refused writes the audit row of a request an approval was missing for; it
	// changes no object.
	"Approvals": {"List", "Get", "Refused", "CheckCreate", "CheckStandingConfirmation", "StandingFor", "PlanReissue", "DeliveryAfterReissue", "PolicyVersion"},
	// EnrollmentBlock answers why an agent cannot take a certificate request,
	// RootCA gives the public part of the agents' root, and Trouble says what
	// stands between a host and its work. Releases is the catalog of the agents
	// this server ships, which only reads.
	"Workers":       {"EnrollmentBlock", "AgentRootCounts", "RootCA", "Trouble", "Releases"},
	"Notifications": {"Definitions", "Channels", "Channel", "Rules", "Rule", "Outbox", "OutboxPage", "ChannelActivity", "ReportSends", "Explain", "Silence", "SummaryStates", "OverviewNow", "PreviewOverview"},
}

// storeWrite is how a store function that changes something is named.
var storeWrite = regexp.MustCompile(`^(Create|Set|Update|Delete|Raise|Close|Put|Record|Insert|Remove|Append|Replace|Mark|Abandon)`)

var testSeams = []string{"LoopbackForTests", "IntuneNamesForTests"}

// intuneNamesFiles carry IntuneNamesForTests from the application to the SCEP server.
var intuneNamesFiles = []string{
	"internal/app/app.go", "internal/lifecycle/objects.go", "internal/lifecycle/scep.go",
	"internal/scep/server.go", "internal/scep/est.go",
}

// Only the application option may supply the service flag. The service passes
// it unchanged to the SCEP options. The other files only declare or read it.
func checkIntuneWrite(path string, dst, src ast.Expr, add func(string, token.Pos, string)) {
	field, _ := ast.Unparen(dst).(*ast.Ident)
	if sel, ok := ast.Unparen(dst).(*ast.SelectorExpr); ok {
		field = sel.Sel
	}
	if field == nil || (field.Name != "IntuneNames" && field.Name != "IntuneNamesForTests") {
		return
	}
	if from, ok := ast.Unparen(src).(*ast.SelectorExpr); ok && field.Name == "IntuneNames" {
		if obj, ok := from.X.(*ast.Ident); ok {
			if path == "internal/app/app.go" && obj.Name == "opt" && from.Sel.Name == "IntuneNamesForTests" ||
				path == "internal/lifecycle/scep.go" && obj.Name == "s" && from.Sel.Name == "IntuneNames" {
				return
			}
		}
	}
	add(RuleTestSeam, field.Pos(), field.Name+" may only forward the test option")
}

// seamHomes are the only packages whose product code may name a seam.
var seamHomes = []string{"internal/netguard/", "internal/authz/", "internal/app/", "internal/archtest/"}

var fixedSeamNames = []string{"FixedTestNetwork", "FixedTests"}

// Only these files wire or consume the fixed-host loopback fixture.
var fixedSeamFiles = []string{
	"internal/app/app.go", "internal/deploy/deploy.go", "internal/deploy/fixed.go",
	"internal/devserver/devserver.go", "internal/devserver/entra.go",
}

var (
	wallClock = []string{"Now", "Sleep", "After", "AfterFunc", "Tick", "NewTimer", "NewTicker", "Since", "Until"}
	// Packages that must work from data only: no adapter or CA is named there.
	generic = []string{"internal/engine/", "internal/deploy/", "internal/lifecycle/", "internal/httpapi/",
		"internal/acme/", "internal/store/", "internal/authz/"}
	productName  = regexp.MustCompile(`(?i)fortios|fortigate|fortinet|letsencrypt|let's encrypt|zerossl|buypass|pebble|\brdgw\b|\bentra\b`)
	platformName = regexp.MustCompile(`_(windows|linux|darwin|freebsd|unix|amd64|arm64|386)(_test)?\.go$`)
	getDate      = regexp.MustCompile(`(?i)\bGet-Date\b`)
	pesterSkip   = regexp.MustCompile(`(?i)(^|\s)-Skip\b|Set-ItResult\s+-Skipped`)
	// Deadlines read the system clock too; internal/clock wraps the one place
	// that may create them.
	ctxDeadline = []string{"WithTimeout", "WithDeadline", "WithTimeoutCause", "WithDeadlineCause"}
	writeMethod = regexp.MustCompile(`(?i)^(post|put|patch|delete)$`)
)

// constString folds a string constant built from literals, parentheses and
// concatenation, so "forti"+"os" is seen as "fortios".
func constString(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(x.Value)
		return v, err == nil
	case *ast.ParenExpr:
		return constString(x.X)
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		l, ok := constString(x.X)
		if !ok {
			return "", false
		}
		r, ok := constString(x.Y)
		return l + r, ok
	}
	return "", false
}

// checkTestMain rejects a TestMain that can end the package's tests without
// running them. It must call m.Run as a statement of its own body, not inside a
// condition, loop or function literal (so "if false { m.Run() }" does not
// count), nothing may return or exit before that statement, and the process must
// exit with exactly the result of m.Run: os.Exit(m.Run()), or os.Exit(code)
// where code is assigned once, directly from m.Run().
func checkTestMain(fn *ast.FuncDecl, imports map[string]string, add func(string, token.Pos, string)) {
	var param string
	if fn.Type.Params != nil && len(fn.Type.Params.List) == 1 && len(fn.Type.Params.List[0].Names) == 1 {
		param = fn.Type.Params.List[0].Names[0].Name
	}
	isRun := func(e ast.Expr) bool {
		call, ok := e.(*ast.CallExpr)
		if !ok || len(call.Args) != 0 {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Run" {
			return false
		}
		id, _ := sel.X.(*ast.Ident)
		return id != nil && id.Name == param && param != ""
	}
	isExit := func(e ast.Expr) (*ast.CallExpr, bool) {
		call, ok := e.(*ast.CallExpr)
		if !ok {
			return nil, false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Exit" {
			return nil, false
		}
		id, _ := sel.X.(*ast.Ident)
		return call, id != nil && imports[id.Name] == "os"
	}
	// The statement that runs the tests, at the top level of the body: either
	// "m.Run()", "code := m.Run()" or "os.Exit(m.Run())".
	runAt, codeVar := -1, ""
	for i, st := range fn.Body.List {
		switch x := st.(type) {
		case *ast.ExprStmt:
			if isRun(x.X) {
				runAt = i
			} else if call, ok := isExit(x.X); ok && len(call.Args) == 1 && isRun(call.Args[0]) {
				runAt = i
			}
		case *ast.AssignStmt:
			if len(x.Lhs) == 1 && len(x.Rhs) == 1 && isRun(x.Rhs[0]) {
				if id, ok := x.Lhs[0].(*ast.Ident); ok && x.Tok == token.DEFINE {
					runAt, codeVar = i, id.Name
				}
			}
		}
		if runAt >= 0 {
			break
		}
	}
	if runAt < 0 {
		add(RuleSkip, fn.Pos(), "TestMain does not call m.Run as a statement of its own body, so it may never run the tests")
		return
	}
	// Nothing before it may leave: a return or an exit there skips the tests.
	for _, st := range fn.Body.List[:runAt] {
		ast.Inspect(st, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.ReturnStmt:
				add(RuleSkip, x.Pos(), "TestMain returns before it runs the tests")
			case *ast.CallExpr:
				if _, ok := isExit(x); ok {
					add(RuleSkip, x.Pos(), "TestMain exits before it runs the tests")
				}
			}
			return true
		})
	}
	// Every exit must carry the result of m.Run, and the variable that holds it
	// must not be assigned anything else.
	reassigned := false
	for _, st := range fn.Body.List[runAt+1:] {
		ast.Inspect(st, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for _, l := range x.Lhs {
					if id, ok := l.(*ast.Ident); ok && codeVar != "" && id.Name == codeVar {
						reassigned = true
					}
				}
			case *ast.IncDecStmt:
				if id, ok := x.X.(*ast.Ident); ok && codeVar != "" && id.Name == codeVar {
					reassigned = true
				}
			}
			return true
		})
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		e, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		call, ok := isExit(e)
		if !ok || len(call.Args) != 1 {
			return true
		}
		switch arg := call.Args[0].(type) {
		case *ast.CallExpr:
			if isRun(arg) {
				return true
			}
		case *ast.Ident:
			if codeVar != "" && arg.Name == codeVar && !reassigned {
				return true
			}
		}
		add(RuleSkip, call.Pos(), "TestMain exits with something other than the result of m.Run")
		return true
	})
}

// Check walks a repository tree and returns every violation.
func Check(root fs.FS) ([]Violation, error) {
	var out []Violation
	err := fs.WalkDir(root, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != "." && (strings.HasPrefix(name, ".") && name != ".github" || name == "web" || name == "node_modules" || name == "testdata" || name == "vendor") {
				return fs.SkipDir
			}
			return nil
		}
		switch {
		case strings.HasSuffix(name, ".go"):
			src, err := fs.ReadFile(root, path)
			if err != nil {
				return err
			}
			out = append(out, checkGo(path, src)...)
		case strings.HasSuffix(name, ".ps1"), strings.HasSuffix(name, ".psm1"):
			src, err := fs.ReadFile(root, path)
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(src), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "#") {
					continue
				}
				if getDate.MatchString(line) {
					out = append(out, Violation{RuleClock, path, i + 1, "Get-Date"})
				}
				if strings.HasSuffix(name, ".Tests.ps1") && pesterSkip.MatchString(line) {
					out = append(out, Violation{RuleSkip, path, i + 1, "skipped test"})
				}
			}
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	shipped, err := checkShipped(root)
	return append(out, shipped...), err
}

// checkShipped follows the imports of the shipped commands through the module,
// reading each package from its directory (also one the walk of Check passes
// over), and reports every import of a package that must not be shipped. Test
// files are not part of what is built into a command. A file that does not parse
// is left to RuleUnparsed.
func checkShipped(root fs.FS) ([]Violation, error) {
	commands, err := fs.ReadDir(root, "cmd")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var queue []string
	for _, c := range commands {
		if dir := "cmd/" + c.Name(); c.IsDir() && dir != devCommand {
			queue = append(queue, dir)
		}
	}
	var out []Violation
	seen := map[string]bool{}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		if seen[dir] {
			continue
		}
		seen[dir] = true
		entries, err := fs.ReadDir(root, dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue // the build reports an import of a package that is not there
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			path := dir + "/" + e.Name()
			src, err := fs.ReadFile(root, path)
			if err != nil {
				return nil, err
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, src, parser.ImportsOnly)
			if err != nil {
				continue
			}
			for _, imp := range file.Imports {
				p, _ := strconv.Unquote(imp.Path.Value)
				rel, ours := strings.CutPrefix(p, module)
				if !ours {
					continue
				}
				if slices.ContainsFunc(notShipped, func(n string) bool { return rel == n || strings.HasPrefix(rel, n+"/") }) {
					out = append(out, Violation{RuleShipped, path, fset.Position(imp.Pos()).Line, "a shipped command reaches " + rel})
					continue
				}
				queue = append(queue, rel)
			}
		}
	}
	return out, nil
}

func windowsAgentBuild(path, constraint string) bool {
	if constraint != "//go:build windows" {
		return false
	}
	switch path {
	case "cmd/vernimp-agent/main_windows.go",
		"internal/agent/bridge_windows.go", "internal/agent/install_windows.go",
		"internal/agent/paths_windows.go", "internal/agent/pipe_windows.go", "internal/agent/service_windows.go",
		"internal/agent/tray_windows.go", "internal/agent/tray_icon_windows.go", "internal/agent/tray_registry_windows.go",
		"internal/agent/update_windows.go", "internal/agent/update_windows_test.go":
		return true
	default:
		return false
	}
}

func linuxAgentBuild(path, constraint string) bool {
	if constraint != "//go:build linux" {
		return false
	}
	switch path {
	case "cmd/vernimp-agent/main_linux.go", "deploy/agent_linux.go",
		"internal/agent/delivery_linux.go", "internal/agent/files_linux.go", "internal/agent/files_linux_test.go",
		"internal/agent/install_linux.go", "internal/agent/service_linux.go", "internal/agent/transaction_linux.go",
		"internal/agent/transport_linux.go", "internal/agent/update_linux.go":
		return true
	default:
		return false
	}
}

func checkGo(path string, src []byte) []Violation {
	var out []Violation
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return []Violation{{RuleUnparsed, path, 0, err.Error()}}
	}
	add := func(rule string, pos token.Pos, what string) {
		out = append(out, Violation{rule, path, fset.Position(pos).Line, what})
	}
	isTest := strings.HasSuffix(path, "_test.go")
	testSupport := isTest || strings.HasPrefix(path, "internal/testutil/")
	inCmd := strings.HasPrefix(path, "cmd/")

	for _, group := range file.Comments {
		for _, c := range group.List {
			if (strings.HasPrefix(c.Text, "//go:build") || strings.HasPrefix(c.Text, "// +build")) &&
				!windowsAgentBuild(path, c.Text) && !linuxAgentBuild(path, c.Text) {
				add(RuleSkip, c.Pos(), "build constraint can exclude tests")
			}
		}
	}
	if isTest && platformName.MatchString(path) {
		switch path {
		case "internal/agent/pipe_windows_test.go", "internal/agent/tray_consent_windows_test.go", "internal/agent/update_windows_test.go":
			// The worker-windows job runs the Win32 probes explicitly.
		case "internal/agent/files_linux_test.go", "internal/agent/mysql_linux_test.go", "internal/agent/mysql_settle_linux_test.go", "internal/updates/trust_linux_test.go":
			// The Linux race job runs the Linux file transaction and trust probes.
		case "internal/httpapi/agent_setup_linux_test.go":
			// The Linux race job runs the setup script in a shell.
		default:
			add(RuleSkip, file.Pos(), "file name excludes the test on some platforms")
		}
	}

	imports := map[string]string{} // local name -> import path
	for _, imp := range file.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		local := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			local = imp.Name.Name
		}
		imports[local] = p
		if p == "time" && local == "." {
			add(RuleClock, imp.Pos(), "dot import of time")
		}
		// Only host adapters may start processes. The offline supervisor
		// has one fixed re-exec of the running image. The elevated tray
		// starts its own pinned copy of the consent page and nothing else.
		if p == "os/exec" && !testSupport && path != "internal/installer/native_linux.go" &&
			path != "internal/agent/bridge_windows.go" && path != "internal/agent/transaction_linux.go" &&
			path != "internal/agent/tray_page_windows.go" &&
			!(imp.Name == nil && fixedTenantInvocation(path, file, fset, src)) {
			add(RuleExec, imp.Pos(), "product code outside host process adapters starts no processes")
		}
		out = append(out, checkImport(path, p, fset.Position(imp.Pos()).Line, testSupport, inCmd)...)
		if !testSupport {
			checkTenancyImport(path, p, local, imp.Pos(), add)
		}
	}
	if !testSupport {
		checkTenancy(path, file, imports, add)
		checkProcessState(path, file, imports, add)
	}

	inHandlers := !isTest && strings.HasPrefix(path, "internal/httpapi/")
	inGeneric := !isTest && slices.ContainsFunc(generic, func(g string) bool { return strings.HasPrefix(path, g) })
	adapterSource := strings.HasPrefix(path, "internal/adapters/") && !isTest &&
		!strings.HasPrefix(path[strings.LastIndex(path, "/")+1:], "write")

	shipped := shippedSource(path)
	activation, testServer := supervisedActivation(path, file), testServerActivation(path, file)
	sftpCalls := sftpChannelCalls(path, file)

	ast.Inspect(file, func(n ast.Node) bool {
		if !isTest && !testServer && n != activation {
			checkSplitActivation(path, n, imports, add)
		}
		if inHandlers {
			checkRouteScope(n, add)
		}
		if !testSupport && (slices.Contains(intuneNamesFiles, path) || strings.HasPrefix(path, "internal/app/")) {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for i, dst := range x.Lhs {
					var src ast.Expr
					if len(x.Lhs) == len(x.Rhs) {
						src = x.Rhs[i]
					}
					checkIntuneWrite(path, dst, src, add)
				}
			case *ast.RangeStmt:
				checkIntuneWrite(path, x.Key, nil, add)
				checkIntuneWrite(path, x.Value, nil, add)
			case *ast.KeyValueExpr:
				checkIntuneWrite(path, x.Key, x.Value, add)
			}
		}
		if shipped {
			checkListeners(path, n, imports, add)
		}
		switch x := n.(type) {
		case *ast.SelectorExpr:
			pkg, _ := x.X.(*ast.Ident)
			sel := x.Sel.Name
			if !testSupport && !sftpCalls[x] && (sel == "InsecureIgnoreHostKey" || slices.Contains([]string{"Run", "Start", "Output", "CombinedOutput", "Shell", "NewSession", "RequestSubsystem", "RequestPty", "Setenv", "SendRequest", "OpenChannel"}, sel)) {
				for _, imp := range imports {
					if imp == "golang.org/x/crypto/ssh" {
						add(RuleArch, x.Pos(), "SSH clients must pin host keys and use only the SFTP subsystem")
					}
				}
			}
			if inHandlers {
				checkHandlerSelector(x, imports, add)
			}
			if pkg != nil && imports[pkg.Name] == "time" && slices.Contains(wallClock, sel) && !strings.HasPrefix(path, "internal/clock/") {
				add(RuleClock, x.Pos(), "time."+sel+" outside internal/clock")
			}
			if testSupport && (sel == "Skip" || sel == "Skipf" || sel == "SkipNow") {
				add(RuleSkip, x.Pos(), sel)
			}
			if testSupport && pkg != nil && imports[pkg.Name] == "testing" && sel == "Short" {
				add(RuleSkip, x.Pos(), "testing.Short")
			}
			if testSupport && pkg != nil && imports[pkg.Name] == "os" && (sel == "Getenv" || sel == "LookupEnv" || sel == "Environ") {
				add(RuleSkip, x.Pos(), "a test that depends on the environment")
			}
			if pkg != nil && imports[pkg.Name] == "context" && slices.Contains(ctxDeadline, sel) && !strings.HasPrefix(path, "internal/clock/") {
				add(RuleClock, x.Pos(), "context."+sel+" outside internal/clock")
			}
			if adapterSource && pkg != nil && imports[pkg.Name] == "net/http" &&
				(sel == "MethodPost" || sel == "MethodPut" || sel == "MethodPatch" || sel == "MethodDelete") {
				add(RuleWrites, x.Pos(), "adapter writes belong in write*.go")
			}
		case *ast.Ident:
			if slices.Contains(testSeams, x.Name) && !testSupport && !slices.ContainsFunc(seamHomes, func(h string) bool { return strings.HasPrefix(path, h) }) {
				add(RuleTestSeam, x.Pos(), x.Name+" is for tests and the code that wires them")
			}
			if slices.Contains(fixedSeamNames, x.Name) && !testSupport && !slices.Contains(fixedSeamFiles, path) {
				add(RuleTestSeam, x.Pos(), x.Name+" is for tests and the code that wires them")
			}
			if x.Name == "IntuneNames" && !testSupport && !slices.Contains(intuneNamesFiles, path) {
				add(RuleTestSeam, x.Pos(), x.Name+" is for tests and the code that wires them")
			}
			if x.Name == "InsecureSkipVerify" && !strings.HasPrefix(path, "internal/netguard/") &&
				!strings.HasPrefix(path, "internal/adapters/tlsprobe/") && !strings.HasPrefix(path, "internal/archtest/") {
				add(RuleTLS, x.Pos(), "InsecureSkipVerify")
			}
			if inGeneric && productName.MatchString(x.Name) {
				add(RuleArch, x.Pos(), "identifier names a product: "+x.Name)
			}
		case *ast.BasicLit, *ast.BinaryExpr:
			// Import paths are handled above. Concatenations are folded, so a
			// product or method name split across literals is still seen.
			v, ok := constString(x.(ast.Expr))
			if !ok {
				break
			}
			if !testSupport && !strings.HasPrefix(path, "internal/archtest/") {
				literal := strings.ToLower(v)
				if strings.Contains(literal, "loopback_for_tests") || strings.Contains(literal, "intune_names_for_tests") || strings.Contains(literal, "fixed_test_network") ||
					strings.Contains(literal, "fixed_tests") || strings.Contains(literal, "fixedtestnetwork") || strings.Contains(literal, "fixedtests") {
					add(RuleTestSeam, x.Pos(), "the test seam is not a configuration key")
				}
			}
			if inGeneric && !strings.Contains(v, "github.com/") && productName.MatchString(v) {
				add(RuleArch, x.Pos(), "string names a product: "+strconv.Quote(v))
			}
			if adapterSource && writeMethod.MatchString(v) {
				add(RuleWrites, x.Pos(), "adapter writes belong in write*.go: "+strconv.Quote(v))
			}
		case *ast.TypeSpec:
			// In the application, the seam is an option, never a member of the
			// configuration: only the struct Options may declare it.
			if st, ok := x.Type.(*ast.StructType); ok && !testSupport && strings.HasPrefix(path, "internal/app/") && x.Name.Name != "Options" {
				for _, f := range st.Fields.List {
					for _, n := range f.Names {
						if slices.Contains(testSeams, n.Name) || slices.Contains(fixedSeamNames, n.Name) {
							add(RuleTestSeam, n.Pos(), n.Name+" is a member of "+x.Name.Name+", which is configuration")
						}
					}
				}
			}
		case *ast.FuncDecl:
			if isTest && x.Name.Name == "TestMain" && x.Body != nil {
				checkTestMain(x, imports, add)
			}
		}
		return true
	})
	if strings.HasPrefix(path, "internal/engine/") && !isTest {
		for i, line := range strings.Split(string(src), "\n") {
			if productName.MatchString(line) && !strings.Contains(line, "github.com/") {
				out = append(out, Violation{RuleArch, path, i + 1, "the engine names a product"})
			}
		}
	}
	return out
}

// checkHandlerSelector applies RuleEntry to one selector expression of the HTTP
// handlers: store.<write>, and members of <x>.Service that are not reads.
func checkHandlerSelector(x *ast.SelectorExpr, imports map[string]string, add func(string, token.Pos, string)) {
	// The answer kept under an Idempotency-Key is the HTTP layer's own memory of
	// what it said, not a change to the system: no role, approval or audit applies
	// to it, and a replay must not depend on any of them. It is the one write the
	// handlers may make, and it is named here so that nothing else slips in beside it.
	const httpMemory = "PutIdempotentAnswer"
	if pkg, ok := x.X.(*ast.Ident); ok && imports[pkg.Name] == module+"internal/store" && storeWrite.MatchString(x.Sel.Name) && x.Sel.Name != httpMemory {
		add(RuleEntry, x.Pos(), "store."+x.Sel.Name+" changes the store; it belongs behind lifecycle.Acting")
	}
	inner, ok := x.X.(*ast.SelectorExpr)
	if !ok {
		return
	}
	if inner.Sel.Name == "Service" {
		if _, ok := handlerReads[x.Sel.Name]; !ok {
			add(RuleEntry, x.Pos(), "Service."+x.Sel.Name+" is not a read; changes go through Service.As(...)")
		}
		return
	}
	if outer, ok := inner.X.(*ast.SelectorExpr); ok && outer.Sel.Name == "Service" {
		if allowed := handlerReads[inner.Sel.Name]; allowed != nil && !slices.Contains(allowed, x.Sel.Name) {
			add(RuleEntry, x.Pos(), "Service."+inner.Sel.Name+"."+x.Sel.Name+" is not a read; changes go through Service.As(...)")
		}
	}
}

// concrete reports whether an import is one particular adapter or DNS provider.
func concrete(p string) bool {
	rest, ok := strings.CutPrefix(p, module+"internal/adapters/")
	if ok {
		return rest != "tlsprobe"
	}
	return strings.HasPrefix(p, module+"internal/dnsprovider/")
}

func checkImport(path, imported string, line int, testSupport, inCmd bool) []Violation {
	var out []Violation
	bad := func(what string) { out = append(out, Violation{RuleArch, path, line, what}) }
	if strings.HasPrefix(path, "internal/engine/") && !testSupport {
		for _, p := range []string{"internal/adapters", "internal/acme", "internal/deploy", "internal/dnsprovider", "internal/lifecycle", "internal/httpapi"} {
			if imported == module+p || strings.HasPrefix(imported, module+p+"/") {
				bad("the engine must not import " + p)
			}
		}
	}
	if concrete(imported) && !testSupport {
		const adapterPrefix = "internal/adapters/"
		pkg := strings.TrimPrefix(imported, module)
		if strings.HasPrefix(pkg, adapterPrefix) && pkg != adapterPrefix+"builtin" {
			if !strings.HasPrefix(path, adapterPrefix+"builtin/") && !strings.HasPrefix(path, pkg+"/") {
				bad("only the builtin set wires " + pkg)
			}
		} else if !inCmd && !strings.HasPrefix(path, pkg+"/") {
			bad("only the command wires " + pkg)
		}
	}
	return out
}
