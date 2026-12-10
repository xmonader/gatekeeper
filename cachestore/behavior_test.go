package cachestore_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/cachestore"
	"github.com/xmonader/gatekeeper/memstore"
	"github.com/xmonader/gatekeeper/sqlitestore"
)

var ctx = context.Background()

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// proc is one "process": its own sqlite handle, cache and Manager over a
// shared database file.
type proc struct {
	m  *gk.Manager
	cs *cachestore.Store
}

func openProc(t *testing.T, path string, opts ...cachestore.Option) proc {
	t.Helper()
	s, err := sqlitestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	cs := cachestore.New(s, opts...)
	m := gk.New(cs)
	must(t, m.RegisterRule("never", func(context.Context, gk.RuleContext) (bool, error) { return false, nil }))
	return proc{m: m, cs: cs}
}

func (p proc) allowed(t *testing.T, subject, item string) bool {
	t.Helper()
	d, err := p.m.Check(ctx, gk.Request{Subject: subject, Item: item})
	if err != nil {
		t.Fatal(err)
	}
	return d.Allowed()
}

func perm(t *testing.T, m *gk.Manager, name string) {
	t.Helper()
	_, err := m.CreateItem(ctx, gk.Item{Name: name, Type: gk.PermissionType})
	must(t, err)
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestCrossProcessRevokeVisibleOnNextCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gk.db")
	a, b := openProc(t, path), openProc(t, path)
	perm(t, a.m, "wire")
	as, err := a.m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "wire"})
	must(t, err)

	for i := 0; i < 3; i++ { // warm B's cache
		if !b.allowed(t, "alice", "wire") {
			t.Fatal("alice must be allowed before the revoke")
		}
	}
	must(t, a.m.Revoke(ctx, as.ID))
	if b.allowed(t, "alice", "wire") {
		t.Fatal("B still allows alice after A revoked her grant")
	}
}

func TestCrossProcessStalenessWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gk.db")
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	a := openProc(t, path)
	b := openProc(t, path, cachestore.MaxStaleness(time.Hour), cachestore.WithClock(clk.now))
	perm(t, a.m, "wire")
	as, err := a.m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "wire"})
	must(t, err)

	if !b.allowed(t, "alice", "wire") {
		t.Fatal("alice must be allowed before the revoke")
	}
	must(t, a.m.Revoke(ctx, as.ID))

	clk.advance(59 * time.Minute)
	if !b.allowed(t, "alice", "wire") {
		t.Fatal("inside the staleness window B must still serve the cached grant")
	}
	clk.advance(2 * time.Minute)
	if b.allowed(t, "alice", "wire") {
		t.Fatal("past the staleness window B must notice the revoke")
	}
}

// Writes through the same cache are visible at once, whatever the window.
func TestOwnWritesInvalidateImmediately(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gk.db")
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	a := openProc(t, path, cachestore.MaxStaleness(24*time.Hour), cachestore.WithClock(clk.now))
	perm(t, a.m, "wire")
	if a.allowed(t, "alice", "wire") {
		t.Fatal("alice must start denied")
	}
	as, err := a.m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "wire"})
	must(t, err)
	if !a.allowed(t, "alice", "wire") {
		t.Fatal("own assign not visible")
	}
	must(t, a.m.Revoke(ctx, as.ID))
	if a.allowed(t, "alice", "wire") {
		t.Fatal("own revoke not visible")
	}
}

func TestCrossProcessDelegationRevoke(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gk.db")
	a, b := openProc(t, path), openProc(t, path)
	perm(t, a.m, "wire")
	_, err := a.m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "wire", Delegable: true})
	must(t, err)
	d, err := a.m.Delegate(ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "wire"})
	must(t, err)

	if !b.allowed(t, "bob", "wire") {
		t.Fatal("bob must hold wire through the delegation")
	}
	must(t, a.m.RevokeDelegation(ctx, d.ID))
	if b.allowed(t, "bob", "wire") {
		t.Fatal("B still allows bob after A revoked the delegation")
	}
}

func TestCrossProcessItemRuleChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gk.db")
	a, b := openProc(t, path), openProc(t, path)
	perm(t, a.m, "wire")
	_, err := a.m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "wire"})
	must(t, err)
	if !b.allowed(t, "alice", "wire") {
		t.Fatal("alice must be allowed before the rule")
	}
	_, err = a.m.UpdateItem(ctx, gk.Item{Name: "wire", Type: gk.PermissionType, Rule: "never"})
	must(t, err)
	if b.allowed(t, "alice", "wire") {
		t.Fatal("B ignores the rule A attached to the item")
	}
}

// readCounter counts every call that reaches the inner store's reads.
type readCounter struct {
	gk.Store
	calls atomic.Int64
}

func (c *readCounter) GetItem(ctx context.Context, n string) (gk.Item, error) {
	c.calls.Add(1)
	return c.Store.GetItem(ctx, n)
}
func (c *readCounter) Children(ctx context.Context, n string) ([]string, error) {
	c.calls.Add(1)
	return c.Store.Children(ctx, n)
}
func (c *readCounter) Parents(ctx context.Context, n string) ([]string, error) {
	c.calls.Add(1)
	return c.Store.Parents(ctx, n)
}
func (c *readCounter) AssignmentsBySubject(ctx context.Context, n string) ([]gk.Assignment, error) {
	c.calls.Add(1)
	return c.Store.AssignmentsBySubject(ctx, n)
}
func (c *readCounter) DelegationsTo(ctx context.Context, n string) ([]gk.Delegation, error) {
	c.calls.Add(1)
	return c.Store.DelegationsTo(ctx, n)
}
func (c *readCounter) DelegationsFrom(ctx context.Context, n string) ([]gk.Delegation, error) {
	c.calls.Add(1)
	return c.Store.DelegationsFrom(ctx, n)
}
func (c *readCounter) LatestAuditSeq(ctx context.Context) (uint64, error) {
	c.calls.Add(1)
	return c.Store.LatestAuditSeq(ctx)
}

// warmFixture builds a role -> permission hierarchy with a delegation so a
// cold Check touches every cached read, then warms the cache.
func warmFixture(t *testing.T, opts ...cachestore.Option) (*gk.Manager, *readCounter) {
	t.Helper()
	rc := &readCounter{Store: memstore.New()}
	m := gk.New(cachestore.New(rc, opts...))
	perm(t, m, "wire")
	_, err := m.CreateItem(ctx, gk.Item{Name: "teller", Type: gk.RoleType})
	must(t, err)
	must(t, m.AddChild(ctx, "teller", "wire"))
	_, err = m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "teller", Delegable: true})
	must(t, err)
	_, err = m.Delegate(ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "wire"})
	must(t, err)
	req := gk.Request{Subject: "bob", Item: "wire"}
	for i := 0; i < 2; i++ {
		if d, err := m.Check(ctx, req); err != nil || !d.Allowed() {
			t.Fatalf("warm-up Check = %+v, %v", d, err)
		}
	}
	return m, rc
}

func TestWarmCheckCostsOneProbe(t *testing.T) {
	m, rc := warmFixture(t)
	before := rc.calls.Load()
	const n = 50
	for i := 0; i < n; i++ {
		if d, err := m.Check(ctx, gk.Request{Subject: "bob", Item: "wire"}); err != nil || !d.Allowed() {
			t.Fatalf("Check = %+v, %v", d, err)
		}
	}
	if got := rc.calls.Load() - before; got != n {
		t.Fatalf("%d warm checks made %d inner calls, want exactly %d (one probe each)", n, got, n)
	}
}

func TestWarmCheckCostsNothingInsideStalenessWindow(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	m, rc := warmFixture(t, cachestore.MaxStaleness(24*time.Hour), cachestore.WithClock(clk.now))
	// The fixture's own writes invalidated the data; one more Check warms
	// it after the last probe.
	if d, err := m.Check(ctx, gk.Request{Subject: "bob", Item: "wire"}); err != nil || !d.Allowed() {
		t.Fatalf("Check = %+v, %v", d, err)
	}
	before := rc.calls.Load()
	for i := 0; i < 50; i++ {
		if d, err := m.Check(ctx, gk.Request{Subject: "bob", Item: "wire"}); err != nil || !d.Allowed() {
			t.Fatalf("Check = %+v, %v", d, err)
		}
	}
	if got := rc.calls.Load() - before; got != 0 {
		t.Fatalf("warm checks inside the window made %d inner calls, want 0", got)
	}
}

func TestMaxEntriesBoundsTheCache(t *testing.T) {
	rc := &readCounter{Store: memstore.New()}
	cs := cachestore.New(rc, cachestore.MaxEntries(1))
	must(t, cs.CreateItem(ctx, gk.Item{Name: "a", Type: gk.PermissionType}))
	must(t, cs.CreateItem(ctx, gk.Item{Name: "b", Type: gk.PermissionType}))
	for i := 0; i < 3; i++ {
		for _, n := range []string{"a", "b"} {
			if _, err := cs.GetItem(ctx, n); err != nil {
				t.Fatal(err)
			}
		}
	}
	// With room for one entry, alternating keys evict each other: every
	// lookup misses.
	if got := rc.calls.Load(); got != 6 {
		t.Fatalf("inner reads = %d, want 6 (cache must not hold more than 1 entry)", got)
	}
}

// slowStore reads the inner value first, then parks until released, which
// models a read that started before a write and finishes after it.
type slowStore struct {
	gk.Store
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *slowStore) GetItem(ctx context.Context, name string) (gk.Item, error) {
	it, err := s.Store.GetItem(ctx, name)
	s.once.Do(func() {
		close(s.started)
		<-s.release
	})
	return it, err
}

func TestStaleFillIsDiscarded(t *testing.T) {
	ss := &slowStore{Store: memstore.New(), started: make(chan struct{}), release: make(chan struct{})}
	cs := cachestore.New(ss)
	must(t, cs.CreateItem(ctx, gk.Item{Name: "x", Type: gk.PermissionType, Description: "old"}))

	type result struct {
		it  gk.Item
		err error
	}
	done := make(chan result)
	go func() {
		it, err := cs.GetItem(ctx, "x")
		done <- result{it, err}
	}()
	<-ss.started // the reader holds "old" and is parked

	must(t, cs.UpdateItem(ctx, gk.Item{Name: "x", Type: gk.PermissionType, Description: "new"}))
	close(ss.release)
	if r := <-done; r.err != nil || r.it.Description != "old" {
		t.Fatalf("racing reader = %+v, %v; it legitimately saw the old value", r.it, r.err)
	}

	got, err := cs.GetItem(ctx, "x")
	must(t, err)
	if got.Description != "new" {
		t.Fatalf("GetItem after the write = %q: a fill that raced the write poisoned the cache", got.Description)
	}
}

func TestReturnedValuesAreCopies(t *testing.T) {
	cs := cachestore.New(memstore.New())
	pol := &gk.ApprovalPolicy{Required: 2, ApproverPermission: "approve", TTL: time.Hour}
	must(t, cs.CreateItem(ctx, gk.Item{Name: "approve", Type: gk.PermissionType}))
	must(t, cs.CreateItem(ctx, gk.Item{Name: "wire", Type: gk.PermissionType, Approval: pol}))
	must(t, cs.CreateItem(ctx, gk.Item{Name: "role", Type: gk.RoleType}))
	must(t, cs.AddChild(ctx, "role", "approve"))
	must(t, cs.CreateAssignment(ctx, gk.Assignment{ID: "a1", Subject: "alice", Item: "wire"}))
	must(t, cs.CreateDelegation(ctx, gk.Delegation{ID: "d1", Delegator: "alice", Delegate: "bob", Item: "wire"}))

	mutate := func() {
		it, err := cs.GetItem(ctx, "wire")
		must(t, err)
		it.Approval.Required = 99
		it.Description = "tampered"
		kids, err := cs.Children(ctx, "role")
		must(t, err)
		kids[0] = "tampered"
		ps, err := cs.Parents(ctx, "approve")
		must(t, err)
		ps[0] = "tampered"
		as, err := cs.AssignmentsBySubject(ctx, "alice")
		must(t, err)
		as[0].Item = "tampered"
		dt, err := cs.DelegationsTo(ctx, "bob")
		must(t, err)
		dt[0].Item = "tampered"
		df, err := cs.DelegationsFrom(ctx, "alice")
		must(t, err)
		df[0].Item = "tampered"
	}
	mutate() // mutates values returned by a miss
	mutate() // mutates values returned by a hit

	it, _ := cs.GetItem(ctx, "wire")
	kids, _ := cs.Children(ctx, "role")
	ps, _ := cs.Parents(ctx, "approve")
	as, _ := cs.AssignmentsBySubject(ctx, "alice")
	dt, _ := cs.DelegationsTo(ctx, "bob")
	df, _ := cs.DelegationsFrom(ctx, "alice")
	if it.Approval.Required != 2 || it.Description != "" || kids[0] != "approve" || ps[0] != "role" ||
		as[0].Item != "wire" || dt[0].Item != "wire" || df[0].Item != "wire" {
		t.Fatalf("caller mutation leaked into the cache: %+v %v %v %v %v %v", it, kids, ps, as, dt, df)
	}
}

func TestErrorsAreNotCached(t *testing.T) {
	inner := memstore.New()
	cs := cachestore.New(inner)
	if _, err := cs.GetItem(ctx, "x"); !errors.Is(err, gk.ErrNotFound) {
		t.Fatalf("GetItem missing = %v, want ErrNotFound", err)
	}
	// Created behind the cache's back: only a cached error would hide it.
	must(t, inner.CreateItem(ctx, gk.Item{Name: "x", Type: gk.PermissionType}))
	if _, err := cs.GetItem(ctx, "x"); err != nil {
		t.Fatalf("GetItem after create = %v; the earlier error was cached", err)
	}
}

type flakyProbe struct {
	gk.Store
	fail atomic.Bool
}

var errProbe = errors.New("probe down")

func (f *flakyProbe) LatestAuditSeq(ctx context.Context) (uint64, error) {
	if f.fail.Load() {
		return 0, errProbe
	}
	return f.Store.LatestAuditSeq(ctx)
}

func TestProbeErrorFailsTheCheckAndRecovers(t *testing.T) {
	fp := &flakyProbe{Store: memstore.New()}
	m := gk.New(cachestore.New(fp))
	perm(t, m, "wire")
	_, err := m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "wire"})
	must(t, err)
	req := gk.Request{Subject: "alice", Item: "wire"}
	if d, err := m.Check(ctx, req); err != nil || !d.Allowed() {
		t.Fatalf("Check = %+v, %v", d, err)
	}
	fp.fail.Store(true)
	d, err := m.Check(ctx, req)
	if !errors.Is(err, errProbe) || d.Allowed() {
		t.Fatalf("Check with failing probe = %+v, %v; want deny with the probe error", d, err)
	}
	fp.fail.Store(false)
	if d, err := m.Check(ctx, req); err != nil || !d.Allowed() {
		t.Fatalf("Check after recovery = %+v, %v", d, err)
	}
}

// Concurrent checks, writes and probes must be race-free (run with -race)
// and must never return a decision older than a completed revoke.
func TestConcurrentChecksAndWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gk.db")
	a, b := openProc(t, path), openProc(t, path)
	perm(t, a.m, "wire")

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := b.m.Check(ctx, gk.Request{Subject: "alice", Item: "wire"}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	for i := 0; i < 25; i++ {
		as, err := a.m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "wire"})
		must(t, err)
		if !b.allowed(t, "alice", "wire") {
			t.Fatalf("round %d: grant not visible to B", i)
		}
		must(t, a.m.Revoke(ctx, as.ID))
		if b.allowed(t, "alice", "wire") {
			t.Fatalf("round %d: revoke not visible to B", i)
		}
	}
	close(stop)
	wg.Wait()
}

func TestCrossProcessRevokeVisibleToLookups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gk.db")
	a, b := openProc(t, path), openProc(t, path)
	perm(t, a.m, "wire")
	as, err := a.m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "wire"})
	must(t, err)
	if !b.allowed(t, "alice", "wire") { // warm B's cache
		t.Fatal("alice must be allowed before the revoke")
	}
	must(t, a.m.Revoke(ctx, as.ID))

	perms, err := b.m.Permissions(ctx, "alice", "", gk.LookupOptions{})
	must(t, err)
	if len(perms) != 0 {
		t.Fatalf("Permissions after revoke in another process = %v, want none", perms)
	}
	ok, err := b.m.Filter(ctx, gk.Request{Subject: "alice", Item: "wire"}, []map[string]any{{}})
	must(t, err)
	if ok[0] {
		t.Fatal("Filter still allows alice after another process revoked her grant")
	}
}
