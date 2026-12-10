package pgstore_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/cachestore"
)

// proc is one "process": its own connection pool, cache and Manager over a
// shared database.
type proc struct {
	m *gk.Manager
}

func openProc(t *testing.T, dsn string) proc {
	t.Helper()
	cs := cachestore.New(openStore(t, dsn))
	m := gk.New(cs)
	if err := m.RegisterRule("never", func(context.Context, gk.RuleContext) (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
	return proc{m: m}
}

func (p proc) allowed(t *testing.T, subject, item string) bool {
	t.Helper()
	d, err := p.m.Check(context.Background(), gk.Request{Subject: subject, Item: item})
	if err != nil {
		t.Fatal(err)
	}
	return d.Allowed()
}

func (p proc) perm(t *testing.T, name string) {
	t.Helper()
	if _, err := p.m.CreateItem(context.Background(), gk.Item{Name: name, Type: gk.PermissionType}); err != nil {
		t.Fatal(err)
	}
}

// Two caches over two pools on one database: a write through one is seen by
// the other on its very next Check, because LatestAuditSeq is a shared,
// commit-ordered revision number.
func TestCrossProcessCacheInvalidation(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	a, b := openProc(t, dsn), openProc(t, dsn)

	a.perm(t, "wire")
	as, err := a.m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "wire", Delegable: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ { // warm B's cache
		if !b.allowed(t, "alice", "wire") {
			t.Fatal("alice must be allowed before the revoke")
		}
	}
	d, err := a.m.Delegate(ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "wire"})
	if err != nil {
		t.Fatal(err)
	}
	if !b.allowed(t, "bob", "wire") {
		t.Fatal("B does not see A's new delegation")
	}
	if err := a.m.RevokeDelegation(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	if b.allowed(t, "bob", "wire") {
		t.Fatal("B still allows bob after A revoked the delegation")
	}
	if _, err := a.m.UpdateItem(ctx, gk.Item{Name: "wire", Type: gk.PermissionType, Rule: "never"}); err != nil {
		t.Fatal(err)
	}
	if b.allowed(t, "alice", "wire") {
		t.Fatal("B ignores the rule A attached to the item")
	}
	if _, err := a.m.UpdateItem(ctx, gk.Item{Name: "wire", Type: gk.PermissionType}); err != nil {
		t.Fatal(err)
	}
	if !b.allowed(t, "alice", "wire") {
		t.Fatal("B does not see the rule removed")
	}
	if err := a.m.Revoke(ctx, as.ID); err != nil {
		t.Fatal(err)
	}
	if b.allowed(t, "alice", "wire") {
		t.Fatal("B still allows alice after A revoked her grant")
	}
}

// Writers on several processes toggle grants while a reader process keeps
// checking; once the writers stop, the reader's answers must match the final
// database state for every subject.
func TestCrossProcessCacheConvergesUnderConcurrentWrites(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	const writers, flips = 4, 25
	reader := openProc(t, dsn)
	reader.perm(t, "wire")

	var wg sync.WaitGroup
	final := make([]bool, writers)
	stop := make(chan struct{})
	rdone := make(chan struct{})
	go func() { // keep the reader's cache hot and busy
		defer close(rdone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			for w := 0; w < writers; w++ {
				if _, err := reader.m.Check(ctx, gk.Request{Subject: fmt.Sprintf("u%d", w), Item: "wire"}); err != nil {
					t.Error(err)
					return
				}
			}
		}
	}()
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := openProc(t, dsn)
			subj := fmt.Sprintf("u%d", w)
			var cur string
			for i := 0; i < flips; i++ {
				if cur == "" {
					a, err := p.m.Assign(ctx, gk.Assignment{Subject: subj, Item: "wire"})
					if err != nil {
						t.Error(err)
						return
					}
					cur = a.ID
				} else {
					if err := p.m.Revoke(ctx, cur); err != nil {
						t.Error(err)
						return
					}
					cur = ""
				}
			}
			final[w] = cur != ""
		}()
	}
	wg.Wait()
	close(stop)
	<-rdone
	if t.Failed() {
		return
	}
	for w := 0; w < writers; w++ {
		if got := reader.allowed(t, fmt.Sprintf("u%d", w), "wire"); got != final[w] {
			t.Errorf("reader sees u%d allowed=%v, database says %v", w, got, final[w])
		}
	}
}
