package api

import (
	"context"
	"sync"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// watcher finds which of the jobs a replica's requests are waiting for have
// ended. It asks the job store once at each interval about all of them, however
// many requests wait.
type watcher struct {
	mu       sync.Mutex
	entries  map[string]*entry
	waiters  int
	limit    int
	stopping bool
	stopped  chan struct{} // closed when the replica is shutting down
}

// entry is one job being waited for, and the requests waiting for it.
type entry struct {
	ended chan struct{} // closed when the job has ended
	refs  int
	done  bool
}

// A waiter is one request's place among those waiting.
type waiter struct {
	w     *watcher
	id    string
	entry *entry
}

func newWatcher(limit int) *watcher {
	return &watcher{entries: map[string]*entry{}, limit: limit, stopped: make(chan struct{})}
}

// join adds a request waiting for a job. It returns nil when the replica is
// waiting for as many requests as it may, or is shutting down: the request is
// then answered as though it had asked for no wait.
//
// @spec API-WAIT-003, API-WAIT-005
func (w *watcher) join(id string) *waiter {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopping || w.waiters >= w.limit {
		return nil
	}
	e := w.entries[id]
	if e == nil {
		e = &entry{ended: make(chan struct{})}
		w.entries[id] = e
	}
	e.refs++
	w.waiters++
	return &waiter{w: w, id: id, entry: e}
}

// leave gives up the request's place. It is safe on a nil waiter.
func (x *waiter) leave() {
	if x == nil {
		return
	}
	w := x.w
	w.mu.Lock()
	defer w.mu.Unlock()
	w.waiters--
	x.entry.refs--
	if x.entry.refs == 0 && w.entries[x.id] == x.entry {
		delete(w.entries, x.id)
	}
}

// ids are the jobs being waited for.
func (w *watcher) ids() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, 0, len(w.entries))
	for id, e := range w.entries {
		if !e.done {
			out = append(out, id)
		}
	}
	return out
}

// ended wakes the requests waiting for these jobs.
func (w *watcher) ended(ids []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, id := range ids {
		if e := w.entries[id]; e != nil && !e.done {
			e.done = true
			close(e.ended)
		}
	}
}

// isStopping reports whether the replica has been asked to stop.
func (w *watcher) isStopping() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.stopping
}

// stop wakes every waiting request, and keeps new ones from waiting.
func (w *watcher) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.stopping {
		w.stopping = true
		close(w.stopped)
	}
}

// Run watches the jobs that requests are waiting for until ctx ends. When it
// ends, every waiting request is answered with where its job is.
//
// @spec API-WAIT-002, API-WAIT-004, API-WAIT-007, API-SUB-006
func (s *Server) Run(ctx context.Context) {
	defer s.watch.stop()
	tick := time.NewTicker(s.cfg.WatchEvery)
	defer tick.Stop()
	var logged time.Time // when a failure was last logged
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		ids := s.watch.ids()
		if len(ids) == 0 {
			continue
		}
		asking, cancel := s.store(ctx)
		ended, err := s.cfg.Jobs.EndedAmong(asking, ids)
		cancel()
		if err != nil {
			// Asked again at the next interval. The failure is said, since requests
			// that are waiting read nothing until they stop, but not at every
			// interval of an outage.
			if ctx.Err() == nil && s.cfg.Log != nil && time.Since(logged) >= watchLogEvery {
				logged = time.Now()
				s.cfg.Log.DependencyFailed(logging.DependencyFailedEvent{
					Dependency: logging.DependencyPostgres, ErrorCode: logging.ErrorJobStoreUnavailable, Err: err,
				})
			}
			continue
		}
		s.watch.ended(ended)
	}
}

// watchLogEvery is the least time between the watcher's logs of a failed query.
const watchLogEvery = 10 * time.Second
