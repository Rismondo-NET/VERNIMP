package store

import (
	"container/list"
	"context"
	"database/sql/driver"
	"errors"
	"strings"
)

// Reading the text of a query costs SQLite more than running most of ours, and
// the scheduler asks the same ones for every certificate every two seconds. So
// a connection keeps its reads prepared. This is below database/sql: it holds
// for every caller, inside transactions too, and no result is ever kept. SQLite
// itself prepares a statement again when the schema has changed since.
//
// The limits are for queries whose text varies, such as lists of IDs: what a
// prepared one takes grows with its values. A pass of the scheduler asks 64
// texts of at most 9 values and 4 KiB.
const (
	keptStatements = 256
	keptText       = 4 << 10
	keptValues     = 16
)

// keptConn is one connection. database/sql lets only one goroutine use it.
type keptConn struct {
	liveDriverConn
	idle  map[string]*list.Element // by text; nil once closed
	order list.List                // of *keptStmt, the last used first
}

// keptStmt is in idle or in use, never both. A query that runs again while its
// rows are still open gets a statement of its own.
type keptStmt struct {
	preparedStmt
	conn *keptConn
	text string
}

type preparedStmt interface {
	driver.Stmt
	driver.StmtQueryContext
	driver.StmtExecContext
}

func keepStatements(c liveDriverConn) *keptConn {
	return &keptConn{liveDriverConn: c, idle: map[string]*list.Element{}}
}

// Only reads: some PRAGMAs act while they are prepared.
func isKept(query string) bool {
	word := strings.TrimSpace(query)
	word = word[:max(strings.IndexAny(word, " \t\r\n"), 0)]
	return len(query) <= keptText && strings.Count(query, "?") <= keptValues &&
		(strings.EqualFold(word, "SELECT") || strings.EqualFold(word, "WITH"))
}

// QueryContext leaves a read to database/sql, which then prepares it, runs it
// and closes the statement together with its rows. It converts the arguments a
// second time then, so a driver.Valuer must give the same value twice.
func (c *keptConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if isKept(query) {
		return nil, driver.ErrSkip
	}
	return c.liveDriverConn.QueryContext(ctx, query, args)
}

func (c *keptConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if e := c.idle[query]; e != nil {
		delete(c.idle, query)
		return c.order.Remove(e).(*keptStmt), nil
	}
	s, err := c.liveDriverConn.PrepareContext(ctx, query)
	if p, ok := s.(preparedStmt); ok && err == nil && isKept(query) {
		return &keptStmt{p, c, query}, nil
	}
	return s, err
}

// Close is called when the rows are closed.
func (s *keptStmt) Close() error {
	c := s.conn
	if c.idle == nil || c.idle[s.text] != nil {
		return s.preparedStmt.Close()
	}
	c.idle[s.text] = c.order.PushFront(s)
	if c.order.Len() <= keptStatements {
		return nil
	}
	oldest := c.order.Remove(c.order.Back()).(*keptStmt)
	delete(c.idle, oldest.text)
	return oldest.preparedStmt.Close()
}

func (c *keptConn) Close() error {
	c.idle = nil
	var errs []error
	for e := c.order.Front(); e != nil; e = e.Next() {
		errs = append(errs, e.Value.(*keptStmt).preparedStmt.Close())
	}
	c.order.Init()
	return errors.Join(append(errs, c.liveDriverConn.Close())...)
}

type keptConnector struct{ driver.Connector }

func (k keptConnector) Connect(ctx context.Context) (driver.Conn, error) {
	raw, err := k.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	conn, ok := raw.(liveDriverConn)
	if !ok {
		return nil, errors.Join(ErrConflict, raw.Close())
	}
	return keepStatements(conn), nil
}
