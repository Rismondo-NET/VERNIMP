package listing

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

type item struct {
	key    int64
	name   string
	size   *int64
	team   string
	detail string
}

var things = Table{From: "things", Key: "things.rowid",
	Columns: map[string]Column{"created": {Expr: "things.rowid"}, "name": {Expr: "name", Text: true}, "size": {Expr: "size"}},
	Search:  []string{"name", "team"}, Detail: "detail", IDs: []string{"printf('thing_%06d',things.rowid)"}}

func database(t testing.TB, items []item) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE things(name TEXT,size INTEGER,team TEXT,detail TEXT)`)
	for i := range items {
		items[i].key = int64(i + 1)
		exec(`INSERT INTO things VALUES(NULLIF(?,''),?,?,?)`, items[i].name, items[i].size, items[i].team, items[i].detail)
	}
	return db
}

func sample(n int) []item {
	r := rand.New(rand.NewPCG(1, 2))
	items := make([]item, n)
	for i := range items {
		size := r.Int64N(5)
		items[i] = item{name: []string{"web", "Web", "BÜRO ", "büro ", "db"}[r.IntN(5)] + []string{"", "2", "10", "02"}[r.IntN(4)], team: []string{"a", "b"}[r.IntN(2)], detail: "{}"}
		if r.IntN(6) == 0 {
			items[i].name = ""
		}
		if r.IntN(4) > 0 {
			items[i].size = &size
		}
	}
	return items
}

// Every order, with and without a search, has to page through exactly the rows
// a plain sort of all of them gives, in that order.
func TestPagesFollowOneOrder(t *testing.T) {
	t.Parallel()
	items := sample(400)
	db := database(t, items)
	for _, sort := range []string{"created", "name", "size"} {
		for _, minus := range []string{"", "-"} {
			for _, search := range []string{"", "BÜRO a", "nowhere"} {
				t.Run(minus+sort+"/"+search, func(t *testing.T) {
					words := strings.Fields(strings.ToLower(search))
					want := slices.DeleteFunc(slices.Clone(items), func(x item) bool { return !matches(x.name+"\n"+x.team, "", words) })
					slices.SortFunc(want, func(a, b item) int {
						by, last := 0, 0
						switch sort {
						case "created":
							by = cmp.Compare(a.key, b.key)
						case "name":
							by, last = Compare(a.name, b.name), missing(a.name == "", b.name == "")
						case "size":
							last = missing(a.size == nil, b.size == nil)
							if a.size != nil && b.size != nil {
								by = cmp.Compare(*a.size, *b.size)
							}
						}
						if minus != "" {
							by = -by
						}
						return cmp.Or(last, by, cmp.Compare(b.key, a.key))
					})
					var got []int64
					values := url.Values{"q": {search}, "sort": {minus + sort}, "limit": {"37"}}
					for {
						page := ask(t, db, values, Condition{})
						if page.Total != len(want) || page.All != len(items) {
							t.Fatalf("total %d of %d, want %d of %d", page.Total, page.All, len(want), len(items))
						}
						got = append(got, page.Keys...)
						if page.Next == "" {
							break
						}
						if len(page.Keys) != 37 {
							t.Fatalf("a page of %d rows continues", len(page.Keys))
						}
						values.Set("after", page.Next)
					}
					var keys []int64
					for _, x := range want {
						keys = append(keys, x.key)
					}
					if !slices.Equal(got, keys) {
						t.Fatalf("got  %v\nwant %v", got, keys)
					}
				})
			}
		}
	}
}

func missing(a, b bool) int {
	if a == b {
		return 0
	}
	if a {
		return 1
	}
	return -1
}

func ask(t testing.TB, db *sql.DB, values url.Values, scope Condition, filters ...Condition) Page {
	t.Helper()
	q, err := things.Parse(values, "-created")
	if err != nil {
		t.Fatal(err)
	}
	page, err := things.Read(t.Context(), db, q, scope, filters...)
	if err != nil {
		t.Fatal(err)
	}
	return page
}

// An ACME order can have a hundred names. The next page still has to follow.
func TestLongTextsStillPage(t *testing.T) {
	t.Parallel()
	table := Table{Columns: map[string]Column{"name": {Text: true}}}
	long := strings.Repeat("\x01ü", 3000)
	next, seen := "", map[int64]bool{}
	for range 3 {
		q, err := table.Parse(url.Values{"limit": {"1"}, "after": {next}}, "name")
		if err != nil {
			t.Fatal(err)
		}
		pick := NewPicker[int64](table, q)
		for key := range int64(3) {
			pick.Add(key, long+strconv.FormatInt(key, 10), key)
		}
		var items []int64
		if items, _, next, err = pick.Page(); err != nil || len(items) != 1 || len(next) > maxCursor {
			t.Fatalf("%d items, a cursor of %d characters, %v", len(items), len(next), err)
		}
		seen[items[0]] = true
	}
	if len(seen) != 3 || next != "" {
		t.Errorf("pages hold %v, then %q", seen, next)
	}
}

func TestScopeAndFiltersCount(t *testing.T) {
	t.Parallel()
	db := database(t, []item{{name: "one", team: "a"}, {name: "two", team: "b"}, {name: "three", team: "a"}})
	scope := Condition{"team=?", []any{"a"}}
	for _, sort := range []string{"-created", "name"} {
		page := ask(t, db, url.Values{"sort": {sort}, "q": {"t"}}, scope, Condition{"name<>?", []any{"none"}})
		if !slices.Equal(page.Keys, []int64{3}) || page.Total != 1 || page.All != 2 {
			t.Errorf("sort %s: %+v", sort, page)
		}
	}
}

// A new row does not move the rows of the following pages.
func TestNewRowsDoNotShiftPages(t *testing.T) {
	t.Parallel()
	db := database(t, []item{{name: "a"}, {name: "b"}, {name: "c"}, {name: "d"}})
	first := ask(t, db, url.Values{"limit": {"2"}}, Condition{})
	if _, err := db.ExecContext(t.Context(), `INSERT INTO things VALUES('e',1,'','{}')`); err != nil {
		t.Fatal(err)
	}
	second := ask(t, db, url.Values{"limit": {"2"}, "after": {first.Next}}, Condition{})
	if !slices.Equal(first.Keys, []int64{4, 3}) || !slices.Equal(second.Keys, []int64{2, 1}) || second.Next != "" || second.Total != 5 {
		t.Fatalf("pages %+v and %+v", first, second)
	}
}

func TestSearchReadsWhatADetailSays(t *testing.T) {
	t.Parallel()
	db := database(t, []item{{name: "a", detail: `{"path":"C:\\Temp","note":"a \u003cb\u003e \"c\""}`}, {name: "b", detail: `{}`}})
	for _, word := range []string{`c:\temp`, `<b>`, `"c"`, "NOTE"} {
		if page := ask(t, db, url.Values{"q": {word}}, Condition{}); !slices.Equal(page.Keys, []int64{1}) {
			t.Errorf("%s finds %v", word, page.Keys)
		}
	}
}

func TestRequestsThatAreRefused(t *testing.T) {
	t.Parallel()
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, values := range map[string]url.Values{
		"unknown column":       {"sort": {"password"}},
		"SQL as a column":      {"sort": {"name; DROP TABLE things"}},
		"an expression":        {"sort": {"(SELECT 1)"}},
		"two signs":            {"sort": {"--name"}},
		"case":                 {"sort": {"NAME"}},
		"long search":          {"q": {strings.Repeat("x", 257)}},
		"invalid text":         {"q": {"\xff"}},
		"time":                 {"since": {"yesterday"}},
		"no rows":              {"limit": {"0"}},
		"too many rows":        {"limit": {"201"}},
		"no number":            {"limit": {"1;"}},
		"cursor":               {"after": {"%"}},
		"cursor without JSON":  {"after": {encode("x")}},
		"cursor of another":    {"after": {encode(`{"s":"name","k":1}`)}},
		"cursor in reverse":    {"after": {encode(`{"s":"created","k":1,"n":1}`)}},
		"cursor with text":     {"after": {encode(`{"s":"-created","k":1,"t":"1 OR 1"}`)}},
		"cursor with a string": {"after": {encode(`{"s":"-created","k":"1"}`)}},
		"cursor with more":     {"after": {encode(`{"s":"-created","k":1,"x":1}`)}},
		"two cursors":          {"after": {encode(`{"s":"-created","k":1}{}`)}},
		"long cursor":          {"after": {strings.Repeat("a", 4097)}},
	} {
		if _, err := things.Parse(values, "-created"); !errors.Is(err, ErrQuery) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSearchTextIsOnlyText(t *testing.T) {
	t.Parallel()
	db := database(t, []item{{name: "plain"}, {name: `it's 100% "_" ok`}})
	for text, want := range map[string]int{`it's`: 1, `%`: 1, `_`: 1, `"`: 1, `' OR 1=1 --`: 0, `'); DROP TABLE things; --`: 0, "*": 0} {
		if page := ask(t, db, url.Values{"q": {text}}, Condition{}); page.Total != want || page.All != 2 {
			t.Errorf("%q matches %d of %d, want %d", text, page.Total, page.All, want)
		}
	}
}

func TestCompare(t *testing.T) {
	t.Parallel()
	ordered := []string{"", "1", "2", "10", "a", "a2", "a10", "a10b", "B", "web", "Ä"}
	for i, a := range ordered {
		for j, b := range ordered {
			if got := Compare(a, b); got != cmp.Compare(i, j) {
				t.Errorf("Compare(%q,%q)=%d", a, b, got)
			}
		}
	}
	for _, same := range [][2]string{{"Web", "wEB"}, {"a01", "a1"}, {"000", "0"}} {
		if Compare(same[0], same[1]) != 0 {
			t.Errorf("%q and %q differ", same[0], same[1])
		}
	}
}

func TestCanceledRead(t *testing.T) {
	t.Parallel()
	db := database(t, []item{{name: "a"}})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	q, err := things.Parse(url.Values{"q": {"a"}}, "-created")
	if err != nil {
		t.Fatal(err)
	}
	if page, err := things.Read(ctx, db, q, Condition{}); err == nil {
		t.Fatalf("a canceled read returned %+v", page)
	}
}

func BenchmarkRead(b *testing.B) {
	db := database(b, sample(50_000))
	for _, values := range []url.Values{{}, {"sort": {"size"}}, {"sort": {"name"}}, {"q": {"büro 10"}}} {
		b.Run(fmt.Sprint(values.Encode()), func(b *testing.B) {
			for b.Loop() {
				ask(b, db, values, Condition{})
			}
		})
	}
}

// A short word is about a name. Only a longer one can be a piece of an ID.
func TestShortWordsDoNotMatchIDs(t *testing.T) {
	t.Parallel()
	db := database(t, []item{{name: "web 4"}, {name: "web 5"}, {name: "db"}, {name: "web 6"}})
	for search, want := range map[string][]int64{"web 4": {1}, "0004": nil, "thing_000004": {4}, "WEB 000004": {4}} {
		if page := ask(t, db, url.Values{"q": {search}}, Condition{}); !slices.Equal(page.Keys, want) && len(page.Keys)+len(want) > 0 {
			t.Errorf("%s: %v, want %v", search, page.Keys, want)
		}
	}
}
