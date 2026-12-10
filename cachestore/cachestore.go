// Package cachestore adds a read cache with cross-process invalidation to
// any gatekeeper.Store.
//
// Access checks read the store dozens of times. Wrapping the store in a
// cachestore.Store serves those reads from memory. Several processes may
// share one database, so the cache watches the store's revision number
// (LatestAuditSeq, which increases on every mutation) and throws everything
// away when it moves. gatekeeper.Manager calls Sync once at the start of
// each access decision, which is where that check happens.
//
// Revocation latency is the security property to reason about. With the
// default MaxStaleness of 0, every decision costs one LatestAuditSeq query,
// and a write by any process is visible to the next decision in every
// other process. With MaxStaleness d, the revision is probed at most once
// per d, so a write made by ANOTHER process can go unnoticed for up to d.
// Writes made through the same cachestore.Store invalidate it immediately,
// whatever d is.
//
// Only reads the evaluator uses are cached: GetItem, Children, Parents,
// AssignmentsBySubject, DelegationsTo and DelegationsFrom. Approval
// requests, votes, audit reads and the List* calls always go to the inner
// store. Errors are never cached, so a missing item is looked up again each
// time.
package cachestore

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	gk "github.com/xmonader/gatekeeper"
)

// DefaultMaxEntries is the entry bound used unless MaxEntries is given.
const DefaultMaxEntries = 100_000

// Option configures a Store.
type Option func(*Store)

// MaxStaleness bounds how long a write made by another process can go
// unnoticed: the revision is probed at most once per d. Zero (the default)
// probes on every Sync. It panics if d is negative.
func MaxStaleness(d time.Duration) Option {
	if d < 0 {
		panic("cachestore: negative MaxStaleness")
	}
	return func(s *Store) { s.staleness = d }
}

// MaxEntries bounds the number of cached lookups. When a fill would exceed
// the bound the whole cache is dropped first, which keeps the bookkeeping
// trivial and the bound hard. It panics if n < 1.
func MaxEntries(n int) Option {
	if n < 1 {
		panic("cachestore: MaxEntries must be at least 1")
	}
	return func(s *Store) { s.maxEntries = n }
}

// WithClock overrides the time source used to decide when the revision
// probe is due. Intended for tests. It panics if now is nil.
func WithClock(now func() time.Time) Option {
	if now == nil {
		panic("cachestore: nil clock")
	}
	return func(s *Store) { s.now = now }
}

// Store is a caching gatekeeper.Store. It also implements gatekeeper.Syncer.
type Store struct {
	inner      gk.Store
	staleness  time.Duration
	maxEntries int
	now        func() time.Time

	mu sync.Mutex
	// gen increases on every invalidation. A fill remembers the generation
	// it started under and is discarded if it moved, so a read that raced
	// with a write cannot put pre-write data back into the cache.
	gen uint64
	// rev is the store revision the cache was filled under; revKnown is
	// false until the first probe.
	rev       uint64
	revKnown  bool
	lastProbe time.Time
	n         int

	items       map[string]gk.Item
	children    map[string][]string
	parents     map[string][]string
	assignments map[string][]gk.Assignment
	delsTo      map[string][]gk.Delegation
	delsFrom    map[string][]gk.Delegation
}

var (
	_ gk.Store  = (*Store)(nil)
	_ gk.Syncer = (*Store)(nil)
)

// New wraps inner. It panics if inner is nil.
func New(inner gk.Store, opts ...Option) *Store {
	if inner == nil {
		panic("cachestore: nil Store")
	}
	s := &Store{
		inner:       inner,
		maxEntries:  DefaultMaxEntries,
		now:         time.Now,
		items:       map[string]gk.Item{},
		children:    map[string][]string{},
		parents:     map[string][]string{},
		assignments: map[string][]gk.Assignment{},
		delsTo:      map[string][]gk.Delegation{},
		delsFrom:    map[string][]gk.Delegation{},
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Sync probes the inner store's revision when the last probe is older than
// MaxStaleness (always when it is 0) and drops the cache if it changed. A
// probe error is returned and leaves the cache untouched; the next Sync
// probes again.
func (s *Store) Sync(ctx context.Context) error {
	s.mu.Lock()
	probedAt := s.now()
	if s.revKnown && s.staleness > 0 && probedAt.Sub(s.lastProbe) < s.staleness {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	// probedAt was taken before the query, so a slow probe never extends
	// the staleness window.
	rev, err := s.inner.LatestAuditSeq(ctx)
	if err != nil {
		return fmt.Errorf("cachestore: revision probe: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.revKnown || rev != s.rev {
		s.invalidateLocked()
		s.rev, s.revKnown = rev, true
	}
	s.lastProbe = probedAt
	return nil
}

func (s *Store) invalidateLocked() {
	s.gen++
	s.dropLocked()
}

func (s *Store) dropLocked() {
	s.n = 0
	clear(s.items)
	clear(s.children)
	clear(s.parents)
	clear(s.assignments)
	clear(s.delsTo)
	clear(s.delsFrom)
}

func (s *Store) invalidate() {
	s.mu.Lock()
	s.invalidateLocked()
	s.mu.Unlock()
}

// write runs a mutation on the inner store and then invalidates, also when
// it failed: an error does not prove nothing was written.
func (s *Store) write(f func() error) error {
	err := f()
	s.invalidate()
	return err
}

// fetch returns a copy of the cached value for key, loading and caching it
// on a miss. A load that overlapped an invalidation is returned but not
// cached.
func fetch[V any](s *Store, tbl map[string]V, key string, load func() (V, error), clone func(V) V) (V, error) {
	s.mu.Lock()
	if v, ok := tbl[key]; ok {
		out := clone(v)
		s.mu.Unlock()
		return out, nil
	}
	gen := s.gen
	s.mu.Unlock()

	v, err := load()
	if err != nil {
		var zero V
		return zero, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen == gen {
		if s.n >= s.maxEntries {
			// Dropping for size is not an invalidation: fills already in
			// flight remain valid, so gen is left alone.
			s.dropLocked()
		}
		tbl[key] = clone(v)
		s.n++
	}
	return v, nil
}

func cloneItem(it gk.Item) gk.Item {
	if it.Approval != nil {
		p := *it.Approval
		it.Approval = &p
	}
	return it
}

func cloneStrings(v []string) []string                   { return slices.Clone(v) }
func cloneAssignments(v []gk.Assignment) []gk.Assignment { return slices.Clone(v) }
func cloneDelegations(v []gk.Delegation) []gk.Delegation { return slices.Clone(v) }

// Cached reads.

func (s *Store) GetItem(ctx context.Context, name string) (gk.Item, error) {
	return fetch(s, s.items, name, func() (gk.Item, error) { return s.inner.GetItem(ctx, name) }, cloneItem)
}

func (s *Store) Children(ctx context.Context, name string) ([]string, error) {
	return fetch(s, s.children, name, func() ([]string, error) { return s.inner.Children(ctx, name) }, cloneStrings)
}

func (s *Store) Parents(ctx context.Context, name string) ([]string, error) {
	return fetch(s, s.parents, name, func() ([]string, error) { return s.inner.Parents(ctx, name) }, cloneStrings)
}

func (s *Store) AssignmentsBySubject(ctx context.Context, subject string) ([]gk.Assignment, error) {
	return fetch(s, s.assignments, subject, func() ([]gk.Assignment, error) { return s.inner.AssignmentsBySubject(ctx, subject) }, cloneAssignments)
}

func (s *Store) DelegationsTo(ctx context.Context, delegate string) ([]gk.Delegation, error) {
	return fetch(s, s.delsTo, delegate, func() ([]gk.Delegation, error) { return s.inner.DelegationsTo(ctx, delegate) }, cloneDelegations)
}

func (s *Store) DelegationsFrom(ctx context.Context, delegator string) ([]gk.Delegation, error) {
	return fetch(s, s.delsFrom, delegator, func() ([]gk.Delegation, error) { return s.inner.DelegationsFrom(ctx, delegator) }, cloneDelegations)
}

// Writes: pass through, then invalidate.

func (s *Store) CreateItem(ctx context.Context, it gk.Item) error {
	return s.write(func() error { return s.inner.CreateItem(ctx, it) })
}

func (s *Store) UpdateItem(ctx context.Context, it gk.Item) error {
	return s.write(func() error { return s.inner.UpdateItem(ctx, it) })
}

func (s *Store) DeleteItem(ctx context.Context, name string) error {
	return s.write(func() error { return s.inner.DeleteItem(ctx, name) })
}

func (s *Store) AddChild(ctx context.Context, parent, child string) error {
	return s.write(func() error { return s.inner.AddChild(ctx, parent, child) })
}

func (s *Store) RemoveChild(ctx context.Context, parent, child string) error {
	return s.write(func() error { return s.inner.RemoveChild(ctx, parent, child) })
}

func (s *Store) CreateAssignment(ctx context.Context, a gk.Assignment) error {
	return s.write(func() error { return s.inner.CreateAssignment(ctx, a) })
}

func (s *Store) DeleteAssignment(ctx context.Context, id string) error {
	return s.write(func() error { return s.inner.DeleteAssignment(ctx, id) })
}

func (s *Store) CreateDelegation(ctx context.Context, d gk.Delegation) error {
	return s.write(func() error { return s.inner.CreateDelegation(ctx, d) })
}

func (s *Store) DeleteDelegation(ctx context.Context, id string) error {
	return s.write(func() error { return s.inner.DeleteDelegation(ctx, id) })
}

func (s *Store) CreateApprovalRequest(ctx context.Context, r gk.ApprovalRequest) error {
	return s.write(func() error { return s.inner.CreateApprovalRequest(ctx, r) })
}

func (s *Store) AddVote(ctx context.Context, v gk.Vote) error {
	return s.write(func() error { return s.inner.AddVote(ctx, v) })
}

func (s *Store) TransitionApprovalRequest(ctx context.Context, id string, from, to gk.ApprovalStatus, closedAt time.Time) error {
	return s.write(func() error { return s.inner.TransitionApprovalRequest(ctx, id, from, to, closedAt) })
}

func (s *Store) PruneAudit(ctx context.Context, before time.Time) (int, error) {
	var n int
	err := s.write(func() (err error) {
		n, err = s.inner.PruneAudit(ctx, before)
		return err
	})
	return n, err
}

// Pass-through reads: never cached.

func (s *Store) ListItems(ctx context.Context) ([]gk.Item, error) { return s.inner.ListItems(ctx) }

func (s *Store) GetAssignment(ctx context.Context, id string) (gk.Assignment, error) {
	return s.inner.GetAssignment(ctx, id)
}

func (s *Store) ListAssignments(ctx context.Context) ([]gk.Assignment, error) {
	return s.inner.ListAssignments(ctx)
}

func (s *Store) GetDelegation(ctx context.Context, id string) (gk.Delegation, error) {
	return s.inner.GetDelegation(ctx, id)
}

func (s *Store) ListDelegations(ctx context.Context) ([]gk.Delegation, error) {
	return s.inner.ListDelegations(ctx)
}

func (s *Store) GetApprovalRequest(ctx context.Context, id string) (gk.ApprovalRequest, error) {
	return s.inner.GetApprovalRequest(ctx, id)
}

func (s *Store) Votes(ctx context.Context, requestID string) ([]gk.Vote, error) {
	return s.inner.Votes(ctx, requestID)
}

func (s *Store) ListAudit(ctx context.Context, f gk.AuditFilter) ([]gk.AuditEntry, error) {
	return s.inner.ListAudit(ctx, f)
}

func (s *Store) LatestAuditSeq(ctx context.Context) (uint64, error) {
	return s.inner.LatestAuditSeq(ctx)
}

func (s *Store) AssignmentsByItem(ctx context.Context, item string) ([]gk.Assignment, error) {
	return s.inner.AssignmentsByItem(ctx, item)
}

func (s *Store) DelegationsByItem(ctx context.Context, item string) ([]gk.Delegation, error) {
	return s.inner.DelegationsByItem(ctx, item)
}
