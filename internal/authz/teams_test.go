package authz

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"strconv"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestTeamActionsClassifyEveryAction(t *testing.T) {
	packages, err := parser.ParseDir(token.NewFileSet(), ".", func(file fs.FileInfo) bool {
		return !strings.HasSuffix(file.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := map[Action]bool{}
	for _, file := range packages["authz"].Files {
		for _, decl := range file.Decls {
			group, ok := decl.(*ast.GenDecl)
			if !ok || group.Tok != token.CONST {
				continue
			}
			var inheritedType ast.Expr
			for _, spec := range group.Specs {
				constant := spec.(*ast.ValueSpec)
				if len(constant.Values) != 0 {
					inheritedType = constant.Type
				}
				name, typed := inheritedType.(*ast.Ident)
				if typed && name.Name == "Action" && len(constant.Values) == 0 {
					t.Fatalf("declare each Action explicitly: %v", constant.Names)
				}
				for _, value := range constant.Values {
					if conversion, ok := value.(*ast.CallExpr); ok {
						if target, ok := conversion.Fun.(*ast.Ident); ok && target.Name == "Action" {
							value = conversion.Args[0]
							name, typed = target, true
						}
					}
					if !typed || name.Name != "Action" {
						continue
					}
					literal, ok := value.(*ast.BasicLit)
					if !ok || literal.Kind != token.STRING {
						t.Fatalf("declare each Action with a string literal: %v", constant.Names)
					}
					id, err := strconv.Unquote(literal.Value)
					if err != nil {
						t.Fatal(err)
					}
					found[Action(id)] = true
				}
			}
		}
	}
	for action := range found {
		if _, ok := teamActionMinimum[action]; !ok {
			t.Errorf("Action %q has no team classification", action)
		}
	}
	for action := range teamActionMinimum {
		if !found[action] {
			t.Errorf("team classification for undeclared Action %q", action)
		}
	}
	for _, action := range []Action{ManageEnrollment, SignCSR, Requests, "unknown"} {
		if allowsTeamAction(action, TeamManage) || allowsTeamAction(action, TeamRead) {
			t.Errorf("%s unexpectedly permits a team grant", action)
		}
	}
}

func TestTeamManageRefusesCrossTeamOwnersEvenWithBothGrants_M01(t *testing.T) {
	scope := Scope{Global: Scoped, Teams: []store.TeamGrant{
		{TeamID: "engineering", Access: TeamManage},
		{TeamID: "operations", Access: TeamManage},
	}}
	if _, err := scope.Authorize(Manage, "engineering", "operations"); !errors.Is(err, ErrRole) {
		t.Fatalf("cross-team write: %v", err)
	}
}

func TestOwnerTeamAuthorization(t *testing.T) {
	grants := []store.TeamGrant{{TeamID: "engineering", Access: TeamManage}, {TeamID: "compliance", Access: TeamRead}}
	for _, tt := range []struct {
		name        string
		global      Role
		action      Action
		owners      []string
		wantTeam    string
		wantRefusal bool
	}{
		{"owned read", "", Read, []string{"engineering"}, "engineering", false},
		{"owned manage", "", Manage, []string{"engineering"}, "engineering", false},
		{"two owned objects", "", Deploy, []string{"engineering", "engineering"}, "engineering", false},
		{"multiple readable teams", "", Read, []string{"engineering", "compliance"}, "engineering", false},
		{"read grant cannot issue", "", Issue, []string{"compliance"}, "", true},
		{"other team", "", Read, []string{"other"}, "", true},
		{"unowned", "", Read, []string{""}, "", true},
		{"cross-team write", "", Manage, []string{"engineering", "compliance"}, "", true},
		{"global action", "", Manage, nil, "", true},
		{"global fallback read", Viewer, Read, []string{""}, "", false},
		{"global read plus team manage", Viewer, Manage, []string{"engineering"}, "engineering", false},
		{"global admin", Admin, Manage, nil, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			team, err := (Scope{Global: tt.global, Teams: grants}).Authorize(tt.action, tt.owners...)
			if team != tt.wantTeam || (err != nil) != tt.wantRefusal || err != nil && !errors.Is(err, ErrRole) {
				t.Fatalf("got (%q, %v)", team, err)
			}
		})
	}
}

func TestTeamNamesUseFirstLabelWildcardAndDefaultDeny(t *testing.T) {
	for _, tt := range []struct {
		patterns []string
		name     string
		allowed  bool
	}{
		{nil, "server.example.test", false},
		{[]string{"*.example.test"}, "SERVER.example.test", true},
		{[]string{"*.example.test"}, "*.example.test", true},
		{[]string{"*.example.test"}, "a.b.example.test", false},
		{[]string{"*.example.test"}, "example.test", false},
		{[]string{"a.example.test"}, "*.example.test", false},
		{[]string{"*.example.test"}, "a..example.test", false},
	} {
		err := CheckTeamNames(store.Team{AllowedNamePatterns: tt.patterns}, []string{tt.name})
		if (err == nil) != tt.allowed {
			t.Errorf("%q against %v: %v", tt.name, tt.patterns, err)
		}
	}
}
