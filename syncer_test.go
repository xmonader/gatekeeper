package gatekeeper_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/memstore"
)

type syncingStore struct {
	*memstore.Store
	syncs atomic.Int64
	err   error
}

func (s *syncingStore) Sync(context.Context) error {
	s.syncs.Add(1)
	return s.err
}

// Every entry point that evaluates access must sync a Syncer store exactly
// once, so a caching store sees other processes' writes before answering.
func TestManagerSyncsOncePerDecision(t *testing.T) {
	ctx := context.Background()
	ss := &syncingStore{Store: memstore.New()}
	m := gk.New(ss)
	mustDo := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := m.CreateItem(ctx, gk.Item{Name: "pay", Type: gk.PermissionType, Approval: &gk.ApprovalPolicy{Required: 1, ApproverPermission: "approve", TTL: 3600e9}})
	mustDo(err)
	_, err = m.CreateItem(ctx, gk.Item{Name: "approve", Type: gk.PermissionType})
	mustDo(err)
	_, err = m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "pay", Delegable: true})
	mustDo(err)
	_, err = m.Assign(ctx, gk.Assignment{Subject: "bob", Item: "approve"})
	mustDo(err)

	steps := []struct {
		name string
		run  func() error
	}{
		{"Check", func() error { _, err := m.Check(ctx, gk.Request{Subject: "alice", Item: "pay"}); return err }},
		{"Delegate", func() error {
			_, err := m.Delegate(ctx, gk.Delegation{Delegator: "alice", Delegate: "carol", Item: "pay"})
			return err
		}},
	}
	var reqID string
	steps = append(steps,
		struct {
			name string
			run  func() error
		}{"RequestApproval", func() error {
			r, err := m.RequestApproval(ctx, gk.Request{Subject: "alice", Item: "pay"})
			reqID = r.ID
			return err
		}},
		struct {
			name string
			run  func() error
		}{"Vote", func() error { _, err := m.Vote(ctx, reqID, "bob", true, ""); return err }},
		struct {
			name string
			run  func() error
		}{"GetApproval", func() error { _, err := m.GetApproval(ctx, reqID); return err }},
		struct {
			name string
			run  func() error
		}{"ConsumeApproval", func() error {
			_, err := m.ConsumeApproval(ctx, reqID, gk.Request{Subject: "alice", Item: "pay"})
			return err
		}},
	)
	for _, st := range steps {
		before := ss.syncs.Load()
		if err := st.run(); err != nil {
			t.Fatalf("%s: %v", st.name, err)
		}
		if got := ss.syncs.Load() - before; got != 1 {
			t.Errorf("%s synced %d times, want 1", st.name, got)
		}
	}
}

func TestSyncErrorFailsClosed(t *testing.T) {
	ctx := context.Background()
	ss := &syncingStore{Store: memstore.New()}
	m := gk.New(ss)
	if _, err := m.CreateItem(ctx, gk.Item{Name: "p", Type: gk.PermissionType}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "p"}); err != nil {
		t.Fatal(err)
	}
	ss.err = errors.New("probe failed")
	d, err := m.Check(ctx, gk.Request{Subject: "alice", Item: "p"})
	if !errors.Is(err, ss.err) || d.Allowed() {
		t.Fatalf("Check = %+v, %v; want deny with the sync error", d, err)
	}
}
