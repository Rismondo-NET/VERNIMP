package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"testing"
)

// Purposes that a function receives or builds, by file and argument.
func variablePurposes() map[string][]string {
	return map[string][]string{
		"internal/lifecycle/connection_certificate.go kind": {"certificate_assertion", "supplied_secret"},
		"internal/lifecycle/objects.go purpose":             {"device-token", "certificate_assertion", "supplied_secret"},
		"internal/lifecycle/secret_stores.go purpose":       {"dns-credential", "device-token", "supplied_secret"},
		"internal/notify/service.go \"notification_\"+":     {"notification_token", "notification_password", "notification_url"},
	}
}

// Every place that seals a credential uses a purpose whose owner after a
// conversion is decided. A new purpose fails here by name, long before an
// installation that holds one is refused.
func TestEverySecretPurposeHasAnOwner(t *testing.T) {
	root := os.DirFS("../..")
	constants := map[string]string{} // package directory and name -> value
	files := map[string]*ast.File{}
	for _, top := range []string{"internal", "cmd"} {
		err := fs.WalkDir(root, top, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.HasPrefix(p, "internal/testutil/") {
				return err
			}
			src, err := fs.ReadFile(root, p)
			if err != nil {
				return err
			}
			f, err := parser.ParseFile(token.NewFileSet(), p, src, 0)
			if err != nil {
				return err
			}
			files[p] = f
			ast.Inspect(f, func(n ast.Node) bool {
				if v, ok := n.(*ast.ValueSpec); ok {
					for i, name := range v.Names {
						if i < len(v.Values) {
							if lit, ok := v.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
								constants[path.Dir(p)+" "+name.Name], _ = strconv.Unquote(lit.Value)
							}
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	variable, found := variablePurposes(), 0
	for p, f := range files {
		imports := map[string]string{}
		for _, spec := range f.Imports {
			name, _ := strconv.Unquote(spec.Path.Value)
			local := path.Base(name)
			if spec.Name != nil {
				local = spec.Name.Name
			}
			imports[local] = strings.TrimPrefix(name, "github.com/Rismondo-NET/VERNIMP/")
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 5 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Put" {
				return true
			}
			found++
			var purposes []string
			where := ""
			switch x := call.Args[3].(type) {
			case *ast.BasicLit:
				value, _ := strconv.Unquote(x.Value)
				purposes = []string{value}
			case *ast.Ident:
				where = x.Name
				if value, ok := constants[path.Dir(p)+" "+x.Name]; ok {
					purposes = []string{value}
				}
			case *ast.SelectorExpr:
				if pkg, ok := x.X.(*ast.Ident); ok {
					where = pkg.Name + "." + x.Sel.Name
					if value, ok := constants[imports[pkg.Name]+" "+x.Sel.Name]; ok {
						purposes = []string{value}
					}
				}
			case *ast.BinaryExpr:
				if lit, ok := x.X.(*ast.BasicLit); ok {
					where = lit.Value + "+"
				}
			}
			if purposes == nil {
				purposes = variable[p+" "+where]
			}
			if len(purposes) == 0 {
				t.Errorf("%s seals a credential with the purpose %q: list its values in variablePurposes", p, where)
			}
			for _, purpose := range purposes {
				if _, ok := splitSecretPurpose(purpose); !ok {
					t.Errorf("%s: purpose %q has no owner in splitSecretPurpose", p, purpose)
				}
			}
			return true
		})
	}
	if found < 20 {
		t.Errorf("only %d places that seal a credential were found", found)
	}
}
