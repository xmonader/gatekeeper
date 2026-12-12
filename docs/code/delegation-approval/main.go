package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/memstore"
)

func main() {
	ctx := context.Background()
	now := time.Date(2026, time.January, 15, 9, 0, 0, 0, time.UTC)
	m := gk.New(memstore.New(), gk.WithClock(func() time.Time { return now }))

	createItems(ctx, m, []gk.Item{
		{Name: "editor", Type: gk.RoleType},
		{Name: "posts:read", Type: gk.PermissionType},
		{Name: "posts:update", Type: gk.PermissionType},
	})
	must(m.AddChild(ctx, "editor", "posts:read"))
	must(m.AddChild(ctx, "editor", "posts:update"))

	assignment, err := m.Assign(ctx, gk.Assignment{
		Subject: "alice", Item: "editor", Domain: "acme", Delegable: true,
		Window: gk.Window{NotAfter: now.Add(30 * 24 * time.Hour)},
	})
	must(err)
	_, err = m.Delegate(ctx, gk.Delegation{
		Delegator: "alice", Delegate: "consultant", Item: "posts:read", Domain: "acme",
		Window: gk.Window{NotAfter: now.Add(7 * 24 * time.Hour)},
	})
	must(err)

	check(ctx, m, gk.Request{Subject: "consultant", Item: "posts:read", Domain: "acme"})
	check(ctx, m, gk.Request{Subject: "consultant", Item: "posts:update", Domain: "acme"})
	must(m.Revoke(ctx, assignment.ID))
	check(ctx, m, gk.Request{Subject: "consultant", Item: "posts:read", Domain: "acme"})

	createItems(ctx, m, []gk.Item{
		{Name: "wire:approve", Type: gk.PermissionType},
		{Name: "wire:send", Type: gk.PermissionType, Approval: &gk.ApprovalPolicy{
			Required: 2, ApproverPermission: "wire:approve", TTL: time.Hour,
		}},
	})
	for _, assignment := range []gk.Assignment{
		{Subject: "alice", Item: "wire:send", Domain: "acme"},
		{Subject: "cfo", Item: "wire:approve", Domain: "acme"},
		{Subject: "ceo", Item: "wire:approve", Domain: "acme"},
	} {
		_, err := m.Assign(ctx, assignment)
		must(err)
	}

	req := gk.Request{
		Subject: "alice", Item: "wire:send", Domain: "acme",
		Params: map[string]any{"to": "acct-9", "amount": 50000},
	}
	decision, err := m.Check(ctx, req)
	must(err)
	fmt.Println("wire check:", decision.Effect)

	approval, err := m.RequestApproval(ctx, req)
	must(err)
	_, err = m.Vote(ctx, approval.ID, "cfo", true, "invoice matches")
	must(err)
	_, err = m.ConsumeApproval(ctx, approval.ID, req)
	expectError("one vote", err, gk.ErrInsufficientApprovals)

	_, err = m.Vote(ctx, approval.ID, "ceo", true, "")
	must(err)
	changed := gk.Request{
		Subject: req.Subject, Item: req.Item, Domain: req.Domain,
		Params: map[string]any{"to": "acct-9", "amount": 50001},
	}
	_, err = m.ConsumeApproval(ctx, approval.ID, changed)
	expectError("changed amount", err, gk.ErrApprovalMismatch)

	decision, err = m.ConsumeApproval(ctx, approval.ID, req)
	must(err)
	fmt.Println("two votes:", decision.Effect)
	_, err = m.ConsumeApproval(ctx, approval.ID, req)
	expectError("replay", err, gk.ErrApprovalClosed)
}

func createItems(ctx context.Context, m *gk.Manager, items []gk.Item) {
	for _, item := range items {
		_, err := m.CreateItem(ctx, item)
		must(err)
	}
}

func check(ctx context.Context, m *gk.Manager, req gk.Request) {
	decision, err := m.Check(ctx, req)
	must(err)
	fmt.Printf("%s %s: %s", req.Subject, req.Item, decision.Effect)
	if decision.Grant != nil {
		fmt.Printf(" (root grant held by %s)", decision.Grant.Root().Holder)
	}
	fmt.Println()
}

func expectError(label string, err, target error) {
	if !errors.Is(err, target) {
		panic(fmt.Sprintf("%s: got %v, want %v", label, err, target))
	}
	fmt.Printf("%s: %v\n", label, target)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
