package archtest

import (
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"go.yaml.in/yaml/v4"
	"golang.org/x/net/html"
)

// The guides use inline Markdown links, ATX headings and HTML pictures.
var (
	docLink        = regexp.MustCompile(`(!?)\[([^\]\n]*)\]\(([^)\n]*)\)`)
	docHeading     = regexp.MustCompile(`^#{1,6}\s+(.+)`)
	docPunctuation = regexp.MustCompile(`[^\pL\pN _-]`)
	formID         = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
)

func TestPublicDocs(t *testing.T) {
	root := os.DirFS("../..")
	files := []string{"README.md", "CONTRIBUTING.md", "SECURITY.md", ".github/pull_request_template.md"}
	if err := fs.WalkDir(root, "docs", func(name string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(name, ".md") {
			files = append(files, name)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, problem := range docProblems(root, files, used) {
		t.Error(problem)
	}

	for _, problem := range pictureProblems(root, used) {
		t.Error(problem)
	}

	const dir = ".github/ISSUE_TEMPLATE"
	entries, err := fs.ReadDir(root, dir)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, entry := range entries {
		file := entry.Name()
		if !slices.Contains([]string{".yml", ".yaml"}, path.Ext(file)) {
			continue
		}
		data, err := fs.ReadFile(root, path.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		if file == "config.yml" {
			var cfg struct {
				Blank *formBool                           `yaml:"blank_issues_enabled"`
				Links []struct{ Name, URL, About string } `yaml:"contact_links"`
			}
			if err := yaml.Load(data, &cfg, yaml.WithKnownFields()); err != nil || cfg.Blank == nil || bool(*cfg.Blank) || len(cfg.Links) != 1 || cfg.Links[0].URL != privateReport || cfg.Links[0].Name == "" || cfg.Links[0].About == "" {
				t.Error("config.yml must disable blank issues and link to private reporting")
			}
			continue
		}
		name, err := checkIssueForm(data)
		if err != nil {
			t.Errorf("%s: %v", file, err)
		}
		if names[name] {
			t.Errorf("%s: duplicate form name", file)
		}
		names[name] = true
	}
	for _, file := range []string{"config", "bug", "integration-report", "integration-request", "documentation", "question"} {
		if _, err := fs.Stat(root, path.Join(dir, file+".yml")); err != nil {
			t.Error(err)
		}
	}
}

func docProblems(root fs.FS, files []string, used map[string]bool) []string {
	var problems []string
	anchors := map[string]bool{}
	var links []struct{ where, target string }
	for _, file := range files {
		data, err := fs.ReadFile(root, file)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		fence := ""
		for i, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if fence != "" {
				if line == fence {
					fence = ""
				}
				continue
			}
			if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
				fence = line[:3]
				continue
			}
			where := fmt.Sprintf("%s:%d", file, i+1)
			if h := docHeading.FindStringSubmatch(line); h != nil {
				base := file + "#" + strings.ReplaceAll(docPunctuation.ReplaceAllString(strings.ToLower(h[1]), ""), " ", "-")
				key := base
				for n := 1; anchors[key]; n++ {
					key = fmt.Sprintf("%s-%d", base, n)
				}
				anchors[key] = true
			}
			check := func(raw string, image bool, alt string) {
				if image && strings.TrimSpace(alt) == "" {
					problems = append(problems, where+": missing image alt text")
				}
				u, err := url.Parse(raw)
				if err != nil || raw == "" {
					problems = append(problems, where+": invalid link "+raw)
					return
				}
				if u.IsAbs() || u.Host != "" {
					if image {
						problems = append(problems, where+": image must be available offline")
						return
					}
					// Links to our own project page name a file of this repository.
					own, ok := strings.CutPrefix(raw, "https://github.com/Rismondo-NET/VERNIMP/")
					if !ok {
						return
					}
					if form := u.Query().Get("template"); strings.HasPrefix(own, "issues/new") {
						if _, err := fs.Stat(root, path.Join(".github/ISSUE_TEMPLATE", form)); form == "" || err != nil {
							problems = append(problems, where+": missing issue form "+raw)
						}
						return
					}
					file, ok := strings.CutPrefix(u.Path, "/Rismondo-NET/VERNIMP/blob/main/")
					if !ok {
						return
					}
					u.Path = "/" + file
				} else if strings.HasPrefix(file, ".github/") {
					problems = append(problems, where+": use the full address, GitHub resolves this link against another page: "+raw)
					return
				}
				target := file
				if strings.HasPrefix(u.Path, "/") {
					target = strings.TrimPrefix(u.Path, "/")
				} else if u.Path != "" {
					target = path.Join(path.Dir(file), u.Path)
				}
				info, err := fs.Stat(root, target)
				if err != nil || image && (info.IsDir() || u.Path == "") {
					problems = append(problems, where+": missing target "+raw)
					return
				}
				if image {
					used[target] = true
				}
				if u.Fragment != "" {
					links = append(links, struct{ where, target string }{where, target + "#" + u.Fragment})
				}
			}
			for _, m := range docLink.FindAllStringSubmatch(line, -1) {
				check(m[3], m[1] == "!", m[2])
			}
			if !strings.Contains(line, "<") {
				continue
			}
			z := html.NewTokenizer(strings.NewReader(line))
			for kind := z.Next(); kind != html.ErrorToken; kind = z.Next() {
				if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
					continue
				}
				tag := z.Token()
				a := map[string]string{}
				for _, attr := range tag.Attr {
					a[attr.Key] = attr.Val
				}
				switch tag.Data {
				case "img":
					check(a["src"], true, a["alt"])
				case "a":
					if a["href"] != "" {
						check(a["href"], false, "")
					}
				}
				if tag.Data == "img" || tag.Data == "source" {
					for _, candidate := range strings.Split(a["srcset"], ",") {
						if fields := strings.Fields(candidate); len(fields) > 0 {
							check(fields[0], true, "picture")
						}
					}
				}
			}
		}
	}
	for _, link := range links {
		if !anchors[link.target] {
			problems = append(problems, link.where+": missing anchor "+link.target)
		}
	}
	return problems
}

const privateReport = "https://github.com/Rismondo-NET/VERNIMP/security/advisories/new"

// Accept the subset of GitHub's form schema used here. Keep string fields
// distinct from YAML booleans and numbers.
type formText string

type formBool bool

func (b *formBool) UnmarshalYAML(n *yaml.Node) error {
	if n.ShortTag() != "!!bool" {
		return fmt.Errorf("expected a boolean at line %d", n.Line)
	}
	*b = formBool(strings.EqualFold(n.Value, "true"))
	return nil
}

func (s *formText) UnmarshalYAML(n *yaml.Node) error {
	if n.ShortTag() != "!!str" || strings.TrimSpace(n.Value) == "" {
		return fmt.Errorf("expected non-empty text at line %d", n.Line)
	}
	*s = formText(n.Value)
	return nil
}

func checkIssueForm(data []byte) (string, error) {
	var form struct {
		Name, Description formText
		Labels            []formText
		Body              []struct {
			Type, ID   formText
			Attributes struct {
				Value, Label, Description formText
				Options                   []yaml.Node
			}
			Validations *struct{ Required *formBool }
		}
	}
	if err := yaml.Load(data, &form, yaml.WithKnownFields()); err != nil {
		return "", err
	}
	if form.Name == "" || form.Description == "" || len(form.Body) < 3 {
		return "", fmt.Errorf("missing name, description or body")
	}
	for _, label := range form.Labels {
		if !slices.Contains([]formText{"bug", "documentation", "duplicate", "enhancement", "good first issue", "help wanted", "invalid", "question", "wontfix"}, label) {
			return "", fmt.Errorf("unknown label %q", label)
		}
	}
	ids, labels := map[formText]bool{}, map[formText]bool{}
	confirmed := false
	for i, field := range form.Body {
		a := field.Attributes
		if i == 0 {
			if field.Type != "markdown" || a.Label != "" || field.Validations != nil || field.ID != "" || len(a.Options) > 0 || a.Description != "" {
				return "", fmt.Errorf("start with a markdown warning")
			}
			for _, part := range []string{privateReport, "host names", "addresses", "account names", "tenant IDs", "tokens", "keys", "device configurations", "captures"} {
				if !strings.Contains(string(a.Value), part) {
					return "", fmt.Errorf("missing privacy warning for %s", part)
				}
			}
			continue
		}
		if !formID.MatchString(string(field.ID)) || ids[field.ID] || a.Label == "" || labels[a.Label] || a.Value != "" {
			return "", fmt.Errorf("invalid or duplicate id or label at field %d", i)
		}
		ids[field.ID], labels[a.Label] = true, true
		if field.Validations != nil && field.Validations.Required == nil {
			return "", fmt.Errorf("missing required flag for %s", field.ID)
		}
		switch field.Type {
		case "input", "textarea":
			if a.Options != nil {
				return "", fmt.Errorf("unexpected options for %s", field.ID)
			}
		case "dropdown", "checkboxes":
			if len(a.Options) == 0 {
				return "", fmt.Errorf("missing options for %s", field.ID)
			}
			seen := map[formText]bool{}
			for _, node := range a.Options {
				var option struct {
					Label    formText
					Required formBool
				}
				if field.Type == "dropdown" {
					if err := node.Decode(&option.Label); err != nil {
						return "", err
					}
				} else {
					if err := node.Decode(&option); err != nil {
						return "", err
					}
					if field.ID == "privacy" && bool(option.Required) {
						confirmed = true
					}
				}
				if option.Label == "" || seen[option.Label] || strings.EqualFold(string(option.Label), "none") {
					return "", fmt.Errorf("invalid option for %s", field.ID)
				}
				seen[option.Label] = true
			}
		default:
			return "", fmt.Errorf("unsupported field type %q", field.Type)
		}
	}
	if !confirmed {
		return "", fmt.Errorf("missing required privacy confirmation")
	}
	return string(form.Name), nil
}

func TestPublicDocsRejectBadExamples(t *testing.T) {
	for _, example := range []string{"[bad](missing.md)", "[bad](#missing)", "![](example.png)", "[bad](https://github.com/Rismondo-NET/VERNIMP/issues/new?template=bugs.yml)", "[bad](https://github.com/Rismondo-NET/VERNIMP/issues/new)", "[bad](https://github.com/Rismondo-NET/VERNIMP/blob/main/missing.md#license)", `<img src="example.png">`} {
		root := fstest.MapFS{"guide.md": {Data: []byte(example)}, "example.png": {}}
		if problems := docProblems(root, []string{"guide.md"}, map[string]bool{}); len(problems) == 0 {
			t.Errorf("accepted %s", example)
		} else {
			t.Log(problems[0])
		}
	}
	data, err := os.ReadFile("../../.github/ISSUE_TEMPLATE/bug.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{"type: input", "type: invalid"}, {"id: steps", "id: version"}, {"label: Steps to reproduce", "label: VERNIMP version"}, {"required: true", "required: false"}, {"required: true", "required: \"true\""}} {
		bad := strings.ReplaceAll(string(data), change[0], change[1])
		if _, err := checkIssueForm([]byte(bad)); err == nil {
			t.Errorf("accepted %s", change[1])
		} else {
			t.Log(err)
		}
	}
}
