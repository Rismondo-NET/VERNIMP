package store

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
)

// The order of write locks in a server with tenants: the platform comes last.
// Whoever holds the platform's writer asks for no other one, so it is never
// held while somebody waits for a tenant, and no two waits can meet in
// opposite order. What a commit on the platform means for a tenant is written
// there afterwards and can be repeated (see authn/tenant_withdrawals.go and
// audit/tenant_session.go). A tenant's writer never waits for another tenant.
//
// Only databases that a running server serves count: a conversion or a new
// tenant works on files that nobody else has open.

const (
	servesTenant   = 1
	servesPlatform = 2
)

// Serve says that several parts of a running server write to the database.
func (d *DB) Serve(platform bool) {
	role := int32(servesTenant)
	if platform {
		role = servesPlatform
	}
	d.serves.Store(role)
}

var (
	checkWriters atomic.Bool // in tests only
	writing      sync.Map    // goroutine -> *DB
)

// CheckWriterOrder is for TestMain: from now on a goroutine that asks for write
// locks against the order ends the tests of the package.
func CheckWriterOrder() { checkWriters.Store(true) }

func (d *DB) orderWriter() (done func()) {
	serves := d.serves.Load()
	if serves == 0 || !checkWriters.Load() {
		return func() {}
	}
	stack := make([]byte, 16<<10)
	stack = stack[:runtime.Stack(stack, false)]
	id := string(bytes.Fields(stack)[1])
	if other, ok := writing.Load(id); ok && other != d {
		if serves != servesPlatform {
			// Not a panic: a background task would contain it.
			fmt.Fprintf(os.Stderr, "a tenant's writer was asked for inside a transaction of another database, see internal/store/writer_order.go\n%s\n", stack)
			os.Exit(2)
		}
		return func() {} // the platform is held inside a tenant's transaction
	}
	writing.Store(id, d)
	return func() { writing.Delete(id) }
}
