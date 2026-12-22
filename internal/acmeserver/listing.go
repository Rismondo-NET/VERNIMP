package acmeserver

import (
	"cmp"
	"context"
	"database/sql"
	"net/url"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/listing"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The status of an order follows from its authorizations and the time, so these
// lists are picked here and not in SQL. They cover every account and order of
// one profile.

func accountList() listing.Table {
	return listing.Table{Columns: map[string]listing.Column{"created": {}, "status": {}, "account": {Text: true}, "contact": {Text: true}}}
}

func orderList() listing.Table {
	return listing.Table{Columns: map[string]listing.Column{"created": {}, "expires": {}, "status": {}, "identifiers": {Text: true}, "account": {Text: true}, "failure": {Text: true}}}
}

// ParseAccounts and ParseOrders read the search, the order and the page of a request.
func ParseAccounts(values url.Values) (listing.Query, error) {
	return accountList().Parse(values, "-created")
}

func ParseOrders(values url.Values) (listing.Query, error) {
	return orderList().Parse(values, "-created")
}

// ListPage is one page of a list over all its rows.
type ListPage[T any] struct {
	Items []T
	// Total counts what matches, All every row of the profile.
	Total, All int
	Next       string
}

func page[T any](pick *listing.Picker[T], all int) (ListPage[T], error) {
	out := ListPage[T]{All: all}
	var err error
	out.Items, out.Total, out.Next, err = pick.Page()
	return out, err
}

// AccountPage searches and sorts every account of a profile. Contacts are left
// out of the search and the order for a reader who may not see them.
func (s *Server) AccountPage(ctx context.Context, profile, status string, contacts bool, ask listing.Query) (ListPage[Account], error) {
	if _, err := s.getProfile(ctx, s.db(), profile); err != nil {
		return ListPage[Account]{}, err
	}
	pick, all := listing.NewPicker[Account](accountList(), ask), 0
	err := s.visitAccounts(ctx, profile, -1, func(key int64, a Account) {
		all++
		if !contacts {
			a.Contacts = nil
		}
		contact := strings.Join(a.Contacts, ", ")
		if status != "" && a.Status != status || !ask.Finds(contact+"\n"+a.Status, a.ID+"\n"+a.Thumbprint+"\n"+a.EABID) {
			return
		}
		var by any = store.Ms(a.Created)
		switch ask.Sort() {
		case "status":
			by = statusRank(a.Status)
		case "account":
			by = a.ID
		case "contact":
			by = contact
		}
		pick.Add(key, by, a)
	})
	if err != nil {
		return ListPage[Account]{}, err
	}
	return page(pick, all)
}

// OrderPage searches and sorts every order of a profile.
func (s *Server) OrderPage(ctx context.Context, profile, status string, ask listing.Query) (ListPage[Order], error) {
	if _, err := s.getProfile(ctx, s.db(), profile); err != nil {
		return ListPage[Order]{}, err
	}
	pick, all := listing.NewPicker[Order](orderList(), ask), 0
	// Both reads see one state, and no writer waits for them.
	tx, err := s.db().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ListPage[Order]{}, err
	}
	defer func() { _ = tx.Rollback() }()
	// An issued or expired order has its status without its authorizations.
	found, err := readAuths(ctx, tx, `a.order_id IN (SELECT id FROM acmes_orders WHERE profile_id=? AND version_id IS NULL AND expires_ms>?)`, profile, store.Ms(s.now()))
	if err != nil {
		return ListPage[Order]{}, err
	}
	auths := map[string][]authorization{}
	for _, a := range found {
		auths[a.order] = append(auths[a.order], a)
	}
	err = visitOrders(ctx, tx, profile, -1, func(key int64, o Order) {
		all++
		s.orderState(&o, auths[o.ID])
		failure := ""
		if o.Problem != nil {
			failure = o.Problem.Detail
		}
		names := make([]string, len(o.Identifiers))
		for i, id := range o.Identifiers {
			names[i] = id.Value
		}
		name := strings.Join(names, ", ")
		if status != "" && o.Status != status || !ask.Finds(name+"\n"+o.Status+"\n"+failure, o.ID+"\n"+o.AccountID) {
			return
		}
		var by any = store.Ms(o.Created)
		switch ask.Sort() {
		case "expires":
			by = store.Ms(o.Expires)
		case "status":
			by = statusRank(o.Status)
		case "identifiers":
			by = name
		case "account":
			by = o.AccountID
		case "failure":
			by = failure
		}
		pick.Add(key, by, o)
	})
	if err != nil {
		return ListPage[Order]{}, err
	}
	return page(pick, all)
}

// statusRank is higher the more a status needs attention.
func statusRank(status string) int64 {
	return cmp.Or(map[string]int64{"ready": 1, "pending": 2, "deactivated": 3, "invalid": 4}[status], 0)
}
