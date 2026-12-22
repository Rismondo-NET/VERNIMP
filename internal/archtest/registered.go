package archtest

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// RuleRegistered keeps the identifiers of what is registered (the type of an
// adapter, the ID of a DNS provider) out of the product code of the generic
// packages. The static productName pattern knows the products that were there
// when it was written; this rule takes the IDs from the registries, so a new
// adapter or provider is held to it without being listed anywhere.
const RuleRegistered = "registered-id"

// registeredExceptions are string literals of the generic packages that name a
// registered ID today, each a known debt and not a pattern to follow. They are
// matched exactly, by file and text, so that nothing slips in beside them; an
// entry that no longer matches is reported, so the list only shrinks.
var registeredExceptions = map[string][]string{
	// The CNAME check of a Delegating provider explains the missing account in
	// the words of the one delegating provider. The text belongs in that
	// provider's definition.
	"internal/lifecycle/dnstest.go": {"the credential has no acme-dns account for "},
}

// minIdentifierID is the shortest ID that is also looked for inside Go
// identifiers. Shorter ones would match parts of ordinary words.
const minIdentifierID = 5

var nonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

// CheckRegistered reports every string literal and identifier in the product
// code (not tests, not testdata) of the generic packages that names one of ids.
// A literal names an ID when the ID stands in it as a word of its own, in any
// case. An identifier names an ID when its letters and digits contain the
// ID's (for IDs of at least minIdentifierID of them). Import paths are left to
// RuleArch.
func CheckRegistered(root fs.FS, ids []string) ([]Violation, error) {
	type pattern struct {
		id, flat string
		word     *regexp.Regexp
	}
	var patterns []pattern
	for _, id := range ids {
		id = strings.ToLower(strings.TrimSpace(id))
		if id == "" || slices.ContainsFunc(patterns, func(p pattern) bool { return p.id == id }) {
			continue
		}
		patterns = append(patterns, pattern{id: id, flat: nonAlnum.ReplaceAllString(id, ""),
			word: regexp.MustCompile(`(^|[^a-z0-9])` + regexp.QuoteMeta(id) + `([^a-z0-9]|$)`)})
	}
	var out []Violation
	used := map[string]map[string]bool{} // file -> exception text -> matched
	for _, dir := range generic {
		dir = strings.TrimSuffix(dir, "/")
		err := fs.WalkDir(root, dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return fs.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := fs.ReadFile(root, path)
			if err != nil {
				return err
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, src, 0)
			if err != nil {
				return nil // RuleUnparsed reports it
			}
			if _, ok := registeredExceptions[path]; ok && used[path] == nil {
				used[path] = map[string]bool{}
			}
			seen := map[string]bool{}
			report := func(pos token.Pos, id, what string) {
				line := fset.Position(pos).Line
				key := strconv.Itoa(line) + "\x00" + id
				if !seen[key] {
					seen[key] = true
					out = append(out, Violation{RuleRegistered, path, line, what})
				}
			}
			ast.Inspect(file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.ImportSpec:
					return false
				case *ast.BasicLit, *ast.BinaryExpr:
					// Concatenations are folded, so an ID split across
					// literals is still seen.
					v, ok := constString(x.(ast.Expr))
					if !ok || strings.Contains(v, "github.com/") {
						break
					}
					if slices.Contains(registeredExceptions[path], v) {
						used[path][v] = true
						break
					}
					lower := strings.ToLower(v)
					for _, p := range patterns {
						if p.word.MatchString(lower) {
							report(x.Pos(), p.id, "string names the registered "+strconv.Quote(p.id)+": "+strconv.Quote(v))
						}
					}
				case *ast.Ident:
					flat := nonAlnum.ReplaceAllString(strings.ToLower(x.Name), "")
					for _, p := range patterns {
						if len(p.flat) >= minIdentifierID && strings.Contains(flat, p.flat) {
							report(x.Pos(), p.id, "identifier names the registered "+strconv.Quote(p.id)+": "+x.Name)
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return out, err
		}
	}
	for path, matched := range used {
		for _, text := range registeredExceptions[path] {
			if !matched[text] {
				out = append(out, Violation{RuleRegistered, path, 0, "the exception " + strconv.Quote(text) + " no longer matches; remove it"})
			}
		}
	}
	return out, nil
}
