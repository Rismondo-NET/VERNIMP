package linuxservices

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"

	"go.yaml.in/yaml/v4"
)

// A document is what every syntax is reduced to: settings that belong to
// nested groups (a server block, a section, a list entry).
type document struct {
	settings []setting
	groups   []group
}

type setting struct {
	name   string // as written: "ssl_certificate", "ssl.pemfile"
	path   string // with the named groups around it: "tls.certificates.certFile"
	values []string
	group  int
	file   string // empty for the command line of the running service
	line   int
}

type group struct {
	parent int
	name   string
	args   []string
	path   string // the named groups from the outermost to this one
	depth  int
}

type syntax int

const (
	// syntaxBlocks: nested { } blocks. The other fields of format refine it.
	syntaxBlocks syntax = iota
	// syntaxApache: <Section> blocks and one directive per line.
	syntaxApache
	// syntaxLines: one "name separator value" per line, optional [sections].
	syntaxLines
	// syntaxYAML also reads JSON.
	syntaxYAML
	syntaxXML
	// syntaxWords: HAProxy. Unindented keywords start a section.
	syntaxWords
)

// expansion names the documented variable syntax of a service. Everything else
// that looks like a variable makes the reference partial.
type expansion int

const (
	expandNone     expansion = iota
	expandDefine             // Apache: Define NAME value, then ${NAME}
	expandSettings           // Postfix, FreeRADIUS: $name, ${name}, $(name)
	expandMacros             // Exim: an earlier UPPERCASE = value
)

type include struct {
	dir      bool   // the value names a directory
	suffix   string // files read from a directory
	optional bool
	command  bool // the value is a program; it is reported, never run
}

// format describes a configuration language as data.
type format struct {
	syntax    syntax
	newline   bool   // blocks: a line end terminates a statement
	equals    bool   // blocks: name = value
	lineBrace bool   // blocks: { opens a block only as the last word of a line
	comments  string // characters that start a comment
	slashes   bool   // blocks: // and /* */ comments
	separator string // lines: "=", ":" or " "; " " also accepts "="
	sections  bool   // lines: [section]
	indent    bool   // lines: an indented line continues the previous one
	backslash bool   // lines: a trailing backslash continues the line
	inline    bool   // lines: a comment can follow a value
	dash      bool   // lines: - and _ are the same in names
	includes  map[string]include
	relative  bool // includes are relative to the including file, not the main one
	expand    expansion
}

// newGroup returns -1 and notes the limit when a file nests too deeply or has
// too many groups. The parsers then stop reading that file.
func (s *scan) newGroup(parent int, name string, args []string) int {
	up := s.doc.groups[parent]
	x := group{parent: parent, name: name, args: args, path: up.path, depth: up.depth + 1}
	if name != "" {
		x.path = joined(up.path, name)
	}
	if s.stopped() || x.depth > maxNesting || len(x.path) > maxName || len(s.doc.groups) > maxSettings {
		s.note(ReasonLimit)
		return -1
	}
	s.doc.groups = append(s.doc.groups, x)
	return len(s.doc.groups) - 1
}

func joined(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

func (s *scan) add(name string, values []string, g int, file string, line int) {
	full := joined(s.doc.groups[g].path, name)
	if s.stopped() || len(s.doc.settings) >= maxSettings || len(full) > maxName {
		s.note(ReasonLimit)
		return
	}
	s.doc.settings = append(s.doc.settings, setting{name: name, path: full, values: values, group: g, file: file, line: line})
}

func (s *scan) parse(data []byte, file string, g, depth int) {
	f := s.format
	switch f.syntax {
	case syntaxBlocks:
		if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 && trimmed[0] == '{' && f.slashes {
			s.parseYAML(data, file, g) // HCL services also accept JSON
			return
		}
		s.parseBlocks(data, file, g, depth)
	case syntaxApache:
		s.parseApache(data, file, g, depth)
	case syntaxLines:
		s.parseLines(data, file, g, depth)
	case syntaxYAML:
		if strings.HasSuffix(file, ".toml") {
			s.format = tomlFormat()
			s.parseLines(data, file, g, depth)
			s.format = f
			return
		}
		s.parseYAML(data, file, g)
	case syntaxXML:
		s.parseXML(data, file, g)
	case syntaxWords:
		s.parseWords(data, file, g)
	}
}

type word struct {
	text   string
	quoted bool
}

// parseBlocks tokenizes one file. Quotes, escapes, comments and ${name} inside
// a word follow the services' own rules.
func (s *scan) parseBlocks(data []byte, file string, g, depth int) {
	f := s.format
	base := g
	var words []word
	var current strings.Builder
	started, quoted := false, false
	assigned := false // the statement has its operator; a later = is part of the value
	line, first, parens := 1, 0, 0
	flush := func() {
		if started {
			words = append(words, word{current.String(), quoted})
		}
		current.Reset()
		started, quoted = false, false
	}
	end := func() {
		flush()
		if len(words) > 0 {
			s.statement(words, file, first, g, depth)
		}
		words, first, assigned = nil, 0, false
	}
	begin := func() {
		if first == 0 {
			first = line
		}
		started = true
	}
	for i := 0; i < len(data); i++ {
		c := data[i]
		next := byte('\n')
		if i+1 < len(data) {
			next = data[i+1]
		}
		switch {
		case c == '\n':
			if f.newline && parens == 0 {
				end()
			} else {
				flush()
			}
			line++
		case c == ' ' || c == '\t' || c == '\r':
			flush()
		case !started && strings.IndexByte(f.comments, c) >= 0, !started && f.slashes && c == '/' && next == '/':
			for i+1 < len(data) && data[i+1] != '\n' {
				i++
			}
		case !started && f.slashes && c == '/' && next == '*':
			stop := bytes.Index(data[i:], []byte("*/"))
			if stop < 0 {
				s.note(ReasonSyntax)
				return
			}
			line += bytes.Count(data[i:i+stop], []byte("\n"))
			i += stop + 1
		case c == '"' || c == '\'' && !f.slashes && !f.lineBrace || c == '`' && f.lineBrace:
			begin()
			quoted = true
			closed := false
			for i++; i < len(data); i++ {
				if data[i] == '\n' {
					line++
				}
				if data[i] == '\\' && c != '`' && i+1 < len(data) && (data[i+1] == c || data[i+1] == '\\') {
					i++
				} else if data[i] == c {
					closed = true
					break
				}
				current.WriteByte(data[i])
			}
			if !closed {
				s.note(ReasonSyntax)
				return
			}
		case c == '\\' && next == '\n':
			flush()
			i++
			line++
		case c == '\\' && i+1 < len(data):
			begin()
			i++
			current.WriteByte(data[i])
		case (c == '$' || c == '%') && next == '{' || c == '{' && f.lineBrace && !lastWord(data, i):
			// A variable or placeholder is part of the word.
			begin()
			for ; i < len(data) && data[i] != '\n'; i++ {
				current.WriteByte(data[i])
				if data[i] == '}' {
					break
				}
			}
			if i < len(data) && data[i] == '\n' {
				i--
			}
		case c == ';' && !f.newline, c == ';' && f.equals && parens == 0:
			end()
		case c == '(' && f.equals:
			parens++
			flush()
		case c == ')' && f.equals && parens > 0:
			parens--
			flush()
		case c == '{':
			flush()
			name, args := "", []string(nil)
			if len(words) > 0 {
				name = words[0].text
				for _, w := range words[1:] {
					args = append(args, w.text)
				}
			}
			if strings.HasSuffix(name, "_by_lua_block") {
				skipped, ok := skipCode(data[i:])
				if !ok {
					s.note(ReasonSyntax)
					return
				}
				line += bytes.Count(data[i:i+skipped], []byte("\n"))
				i += skipped - 1
				words, first, assigned = nil, 0, false
				continue
			}
			if f.lineBrace && g != base && len(args) > 0 {
				s.add(name, args, g, file, first) // a directive that also has options
			}
			words, first, assigned = nil, 0, false
			if g = s.newGroup(g, name, args); g < 0 {
				return
			}
		case c == '}':
			end()
			if g == base {
				s.note(ReasonSyntax)
				return
			}
			g = s.doc.groups[g].parent
		case f.equals && c == '=' && parens == 0 && !assigned:
			assigned = true
			flush()
			begin()
			current.WriteByte('=')
			flush()
		default:
			begin()
			current.WriteByte(c)
		}
	}
	end()
	if g != base {
		s.note(ReasonSyntax)
	}
}

func lastWord(data []byte, i int) bool {
	if i > 0 && data[i-1] != ' ' && data[i-1] != '\t' && data[i-1] != '\n' {
		return false
	}
	for i++; i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r'); i++ {
	}
	return i == len(data) || data[i] == '\n' || data[i] == '#'
}

// skipCode passes over embedded Lua by counting braces outside strings.
func skipCode(data []byte) (int, bool) {
	depth := 0
	for i := 0; i < len(data); i++ {
		switch c := data[i]; c {
		case '"', '\'':
			for i++; i < len(data) && data[i] != c; i++ {
				if data[i] == '\\' {
					i++
				}
			}
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

func (s *scan) statement(words []word, file string, line, g, depth int) {
	name := words[0].text
	values := words[1:]
	if s.format.equals && len(values) > 0 && !values[0].quoted && values[0].text == "=" {
		values = values[1:]
	} else if s.format.equals && len(values) > 1 && !values[1].quoted && values[1].text == "=" {
		return // += and other compound forms never select a certificate here
	}
	texts := make([]string, len(values))
	for i, w := range values {
		texts[i] = w.text
	}
	if inc, ok := s.format.includes[strings.ToLower(name)]; ok {
		if len(texts) > 0 {
			s.include(inc, texts[0], file, g, depth)
		}
		return
	}
	s.add(name, texts, g, file, line)
}

// splitWords handles quotes and backslashes in one logical line.
func splitWords(line string) (words []string, ok bool) {
	var current strings.Builder
	started := false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; c {
		case ' ', '\t', '\r':
			if started {
				words = append(words, current.String())
				current.Reset()
				started = false
			}
		case '"', '\'':
			started = true
			for i++; ; i++ {
				if i >= len(line) {
					return nil, false
				}
				if line[i] == c {
					break
				}
				if line[i] == '\\' && c == '"' && i+1 < len(line) && (line[i+1] == '"' || line[i+1] == '\\') {
					i++
				}
				current.WriteByte(line[i])
			}
		case '\\':
			started = true
			if i+1 < len(line) {
				i++
				current.WriteByte(line[i])
			}
		default:
			started = true
			current.WriteByte(c)
		}
	}
	if started {
		words = append(words, current.String())
	}
	return words, true
}

type logicalLine struct {
	text   string
	number int
}

func logicalLines(data []byte, backslash, indent, folded bool, comments string) []logicalLine {
	var out []logicalLine
	// The current line is built once, however many continuations it has.
	var current strings.Builder
	first, open := 0, false
	flush := func() {
		if open {
			out = append(out, logicalLine{current.String(), first})
		}
		current.Reset()
	}
	number, joined := 0, false
	for raw := range strings.SplitSeq(string(data), "\n") {
		number++
		raw = strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(raw)
		if indent && (trimmed == "" || strings.IndexByte(comments, trimmed[0]) >= 0) {
			continue
		}
		more := backslash && strings.HasSuffix(raw, "\\")
		if more {
			raw = strings.TrimSuffix(raw, "\\")
		}
		if open && (joined || indent && (raw[0] == ' ' || raw[0] == '\t')) {
			if folded { // LDIF breaks a value anywhere and marks it with one space
				raw = raw[1:]
			} else if indent {
				raw = strings.TrimSpace(raw)
				if !joined {
					raw = " " + raw
				}
			}
		} else {
			flush()
			first, open = number, true
		}
		current.WriteString(raw)
		joined = more
	}
	flush()
	return out
}

func (s *scan) parseApache(data []byte, file string, g, depth int) {
	base := g
	for _, l := range logicalLines(data, true, false, false, "") {
		if s.stopped() {
			return
		}
		text := strings.TrimSpace(l.text)
		if text == "" || text[0] == '#' {
			continue
		}
		if strings.HasPrefix(text, "</") {
			if g == base {
				s.note(ReasonSyntax)
				return
			}
			g = s.doc.groups[g].parent
			continue
		}
		section := text[0] == '<'
		if section {
			text = strings.TrimSuffix(strings.TrimPrefix(text, "<"), ">")
		}
		words, ok := splitWords(text)
		if !ok || len(words) == 0 {
			s.note(ReasonSyntax)
			continue
		}
		if section {
			if g = s.newGroup(g, words[0], words[1:]); g < 0 {
				return
			}
			continue
		}
		if strings.EqualFold(words[0], "Define") && s.format.expand == expandDefine {
			if len(words) == 3 && !s.define(words[1], words[2]) {
				return
			}
			continue
		}
		if inc, ok := s.format.includes[strings.ToLower(words[0])]; ok {
			if len(words) > 1 {
				s.include(inc, words[1], file, g, depth)
			}
			continue
		}
		s.add(words[0], words[1:], g, file, l.number)
	}
	if g != base {
		s.note(ReasonSyntax)
	}
}

// define stores a variable with its own variables resolved. It returns false
// at the limit, and the parser then stops reading that file: a short line can
// repeat a long value.
func (s *scan) define(name, value string) bool {
	value, _ = s.expand(value)
	if old, ok := s.defined[name]; ok {
		s.definedBytes -= len(name) + len(old)
		delete(s.defined, name)
	}
	if len(s.defined) >= maxSettings || s.definedBytes+len(name)+len(value) > maxConfigBytes {
		s.note(ReasonLimit)
		return false
	}
	s.definedBytes += len(name) + len(value)
	s.defined[name] = value
	return true
}

func (s *scan) parseLines(data []byte, file string, g, depth int) {
	f := s.format
	root := g
	for _, l := range logicalLines(data, f.backslash, f.indent, strings.HasSuffix(file, ".ldif"), f.comments) {
		text := strings.TrimSpace(l.text)
		if text == "" {
			continue
		}
		name, value := cutSetting(text, f.separator)
		if inc, ok := f.includes[strings.ToLower(name)]; ok {
			value, _ = plainValue(value, f)
			s.include(inc, value, file, g, depth)
			continue
		}
		if strings.IndexByte(f.comments, text[0]) >= 0 {
			continue
		}
		if f.sections && text[0] == '[' {
			end := strings.LastIndexByte(text, ']')
			if hash := strings.IndexAny(text, "#;"); hash > 0 && f.inline && hash < end {
				end = strings.LastIndexByte(text[:hash], ']')
			}
			if end < 0 {
				s.note(ReasonSyntax)
				continue
			}
			if g = s.newGroup(root, strings.Trim(text[:end], "[] \t"), nil); g < 0 {
				return
			}
			continue
		}
		if f.dash {
			name = strings.ReplaceAll(name, "-", "_")
		}
		value, ok := plainValue(value, f)
		if !ok {
			s.note(ReasonSyntax)
			continue
		}
		s.add(name, []string{value}, g, file, l.number)
	}
}

func cutSetting(text, separator string) (string, string) {
	at := -1
	switch separator {
	case " ":
		at = strings.IndexAny(text, " \t=")
	default:
		at = strings.Index(text, separator)
		// An include directive is a word of its own in every format.
		if space := strings.IndexAny(text, " \t"); space > 0 && strings.IndexByte("#!.@", text[0]) >= 0 && (at < 0 || space < at) {
			at = space
		}
	}
	if at < 0 {
		return text, ""
	}
	name, value := strings.TrimSpace(text[:at]), strings.TrimSpace(text[at+1:])
	if separator == " " || separator == "=" {
		value = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(value, "="), ">"))
	}
	return name, value
}

func plainValue(value string, f format) (string, bool) {
	if value == "" {
		return "", true
	}
	if q := value[0]; q == '"' || q == '\'' {
		end := strings.IndexByte(value[1:], q)
		if end < 0 {
			return "", false
		}
		return value[1 : end+1], true
	}
	if f.inline {
		for i := 1; i < len(value); i++ {
			if strings.IndexByte(f.comments, value[i]) >= 0 && (value[i-1] == ' ' || value[i-1] == '\t') {
				return strings.TrimSpace(value[:i]), true
			}
		}
	}
	return value, true
}

// parseYAML keeps mappings in the setting path and starts a group only for a
// list entry: a certificate and its key belong to the same entry.
func (s *scan) parseYAML(data []byte, file string, g int) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		s.note(ReasonSyntax)
		return
	}
	count := 0
	var walk func(n *yaml.Node, prefix string, g, depth int)
	walk = func(n *yaml.Node, prefix string, g, depth int) {
		if count++; s.stopped() || count > maxSettings || depth > maxNesting || len(prefix) > maxName {
			s.note(ReasonLimit)
			return
		}
		switch n.Kind {
		case yaml.DocumentNode:
			for _, c := range n.Content {
				walk(c, prefix, g, depth+1)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				walk(n.Content[i+1], joined(prefix, n.Content[i].Value), g, depth+1)
			}
		case yaml.SequenceNode:
			for _, c := range n.Content {
				entry := s.newGroup(g, "", nil)
				if entry < 0 {
					return
				}
				walk(c, prefix, entry, depth+1)
			}
		case yaml.AliasNode:
			if n.Alias != nil {
				walk(n.Alias, prefix, g, depth+1)
			}
		case yaml.ScalarNode:
			if prefix != "" {
				s.add(prefix, []string{n.Value}, g, file, n.Line)
			}
		}
	}
	walk(&root, "", g, 0)
}

func (s *scan) parseXML(data []byte, file string, g int) {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	base := g
	for {
		token, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			s.note(ReasonSyntax)
			return
		}
		switch x := token.(type) {
		case xml.StartElement:
			if g = s.newGroup(g, x.Name.Local, nil); g < 0 {
				return
			}
			line, _ := d.InputPos()
			for _, a := range x.Attr {
				s.add(a.Name.Local, []string{a.Value}, g, file, line)
			}
		case xml.EndElement:
			if g != base {
				g = s.doc.groups[g].parent
			}
		}
	}
}

// haproxySection reports whether a keyword starts a section.
func haproxySection(name string) bool {
	switch name {
	case "global", "defaults", "frontend", "backend", "listen", "crt-store", "cache",
		"peers", "resolvers", "userlist", "program", "ring", "http-errors", "log-forward", "log-profile", "mailers", "fcgi-app", "traces", "acme":
		return true
	}
	return false
}

func (s *scan) parseWords(data []byte, file string, g int) {
	root := g
	for _, l := range logicalLines(data, false, false, false, "") {
		text := l.text
		if at := commentStart(text); at >= 0 {
			text = text[:at]
		}
		words, ok := splitWords(text)
		if !ok {
			s.note(ReasonSyntax)
			continue
		}
		if len(words) == 0 {
			continue
		}
		if words[0] == ".if" || words[0] == ".elif" {
			s.note(ReasonVariable) // conditional blocks depend on the running process
		}
		if haproxySection(words[0]) {
			if g = s.newGroup(root, words[0], words[1:]); g < 0 {
				return
			}
			continue
		}
		s.add(words[0], words[1:], g, file, l.number)
	}
}

// commentStart finds an unquoted, unescaped # that starts a word.
func commentStart(text string) int {
	var quote byte
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			return i
		}
	}
	return -1
}
