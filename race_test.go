package gatekeeper_test

import (
	"context"
	"errors"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/memstore"
)

// consumeAfterVote simulates another process consuming the request between
// a vote being recorded and the veto transition.
type consumeAfterVote struct{ *memstore.Store }

func (s consumeAfterVote) AddVote(ctx context.Context, v gk.Vote) error {
	if err := s.Store.AddVote(ctx, v); err != nil {
		return err
	}
	return s.Store.TransitionApprovalRequest(ctx, v.RequestID, gk.ApprovalPending, gk.ApprovalConsumed, v.At)
}

func TestVetoAfterConcurrentConsumeReportsClosed(t *testing.T) {
	ctx := context.Background()
	m := gk.New(consumeAfterVote{memstore.New()})
	m.CreateItem(ctx, gk.Item{Name: "approve", Type: gk.PermissionType})
	m.CreateItem(ctx, gk.Item{Name: "send", Type: gk.PermissionType,
		Approval: &gk.ApprovalPolicy{Required: 1, ApproverPermission: "approve", TTL: time.Hour, Veto: true}})
	m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "send"})
	m.Assign(ctx, gk.Assignment{Subject: "boss", Item: "approve"})
	r, err := m.RequestApproval(ctx, gk.Request{Subject: "alice", Item: "send"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.Vote(ctx, r.ID, "boss", false, "no")
	if !errors.Is(err, gk.ErrApprovalClosed) {
		t.Fatalf("err = %v, want ErrApprovalClosed", err)
	}
}
