package agent

import (
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
)

// Only the installed tray can register a read. No request metadata is
// broadcast in Status. A service restart loses only the cache: a running
// tray registers its own random tags again, without ever replaying a send.
type requestLookups struct {
	mu       sync.Mutex
	readers  []requestReader
	states   map[string]string
	observed time.Time
}
type requestReader struct {
	tag  string
	seen time.Time
}

func (r *requestLookups) query(now time.Time) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.readers = slices.DeleteFunc(r.readers, func(entry requestReader) bool {
		return now.Before(entry.seen) || now.Sub(entry.seen) > time.Minute
	})
	var tags []string
	for _, entry := range r.readers {
		tags = append(tags, entry.tag)
	}
	return strings.Join(tags, ",")
}

func (r *requestLookups) observe(query string, reply Reply, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states = nil
	if reply.Failure == "" && (reply.Status == 200 || reply.Status == 204) {
		r.states = requesttrack.Decisions(query, reply.RequestDecisions)
		r.observed = now
	}
}

// Read only the tags explicitly supplied by this tray. Retain at most eight
// recently requested tags across sessions, with the newest first.
func (r *requestLookups) read(query string, now time.Time) string {
	tags := requesttrack.Tags(query)
	if tags == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	readers := make([]requestReader, 0, requesttrack.Limit)
	pairs := make([]string, 0, len(tags))
	for _, tag := range tags {
		readers = append(readers, requestReader{tag, now})
		state := r.states[tag]
		if state == "" || now.Before(r.observed) || now.Sub(r.observed) > time.Minute {
			state = "unknown"
		}
		pairs = append(pairs, tag+"="+state)
	}
	for _, old := range r.readers {
		if len(readers) == requesttrack.Limit {
			break
		}
		if !slices.Contains(tags, old.tag) {
			readers = append(readers, old)
		}
	}
	r.readers = readers
	return strings.Join(pairs, ",")
}
