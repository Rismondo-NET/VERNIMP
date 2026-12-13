package recordapi

import (
	"strconv"
	"strings"
	"testing"
)

// txt is record id with challenge value v on the shared owner name, as the
// API lists it, plus the wire form of the value.
func (f fixture) txt(id int, v string) (row, data string, s step) {
	data = strconv.Quote(v)
	if f.api.quotedTXT {
		data = strconv.Quote(data)
	}
	row = strings.Replace(f.other(id), f.data, data, 1)
	key := strconv.Itoa(id)
	if f.id == "vultr" {
		key = "record-" + key
	}
	return row, data, step{method: "GET", suffix: "/" + key, status: 200, body: f.one(row)}
}

// A wildcard and its base name share one _acme-challenge owner with two
// active values, next to an unrelated stale value. Each value is created
// once, repeats do not duplicate it, and each cleanup removes only its own
// record, in either order.
func TestSharedOwnerKeepsIndependentValues(t *testing.T) {
	const wildcard, base, stale = "Wildcard_Challenge-A", "Base_Challenge-B", "Stale_Challenge-Old"
	for _, f := range fixtures {
		for _, baseFirst := range []bool{false, true} {
			t.Run(f.id+"/baseFirst="+strconv.FormatBool(baseFirst), func(t *testing.T) {
				old, _, _ := f.txt(1, stale)
				a, aData, aGet := f.txt(2, wildcard)
				b, bData, bGet := f.txt(3, base)
				create := func(row, data string) step {
					return step{method: "POST", status: 201, body: f.one(row), data: data}
				}
				del := func(get step) step { return step{method: "DELETE", suffix: get.suffix, status: 204} }
				all := f.list(old, a, b)
				firstVal, firstGet, secondVal, secondGet, remainder := wildcard, aGet, base, bGet, b
				if baseFirst {
					firstVal, firstGet, secondVal, secondGet, remainder = base, bGet, wildcard, aGet, a
				}
				open := f.server(t,
					f.list(old), create(a, aData), // present wildcard
					f.list(old, a), create(b, bData), // present base beside it
					all, all, // repeated presents: no further POST
					all, firstGet, del(firstGet), f.list(old, remainder),
					f.list(old, remainder), secondGet, del(secondGet), f.list(old),
					f.list(old), // repeated cleanup finds nothing to remove
				)
				for _, v := range []string{wildcard, base, wildcard, base} {
					if err := open().Present(t.Context(), fqdn, v); err != nil {
						t.Fatal(err)
					}
				}
				for _, v := range []string{firstVal, secondVal, secondVal} {
					if err := open().CleanUp(t.Context(), fqdn, v); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}
