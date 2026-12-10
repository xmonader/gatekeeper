package gatekeeper_test

import (
	"context"
	"errors"
	"fmt"
	"time"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/memstore"
)

// A company gives alice a time-boxed, delegable editor role; she delegates
// part of it to an outside consultant. Revoking alice cuts the consultant
// off too.
func Example_delegation() {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	m := gk.New(memstore.New(), gk.WithClock(func() time.Time { return now }))

	m.CreateItem(ctx, gk.Item{Name: "editor", Type: gk.RoleType})
	m.CreateItem(ctx, gk.Item{Name: "posts:update", Type: gk.PermissionType})
	m.CreateItem(ctx, gk.Item{Name: "posts:read", Type: gk.PermissionType})
	m.AddChild(ctx, "editor", "posts:update")
	m.AddChild(ctx, "posts:update", "posts:read")

	asg, _ := m.Assign(ctx, gk.Assignment{
		Subject: "alice", Item: "editor", Domain: "acme", Delegable: true,
		Window: gk.Window{NotAfter: now.Add(30 * 24 * time.Hour)},
	})
	_, err := m.Delegate(ctx, gk.Delegation{
		Delegator: "alice", Delegate: "consultant", Item: "posts:read", Domain: "acme",
		Window: gk.Window{NotAfter: now.Add(7 * 24 * time.Hour)},
	})
	fmt.Println("delegate:", err)

	check := func(who, perm string) {
		d, _ := m.Check(ctx, gk.Request{Subject: who, Item: perm, Domain: "acme"})
		fmt.Printf("%s %s: %s", who, perm, d.Effect)
		if d.Grant != nil {
			fmt.Printf(" (root grant held by %s)", d.Grant.Root().Holder)
		}
		fmt.Println()
	}
	check("consultant", "posts:read")
	check("consultant", "posts:update")

	m.Revoke(ctx, asg.ID)
	check("consultant", "posts:read")
	// Output:
	// delegate: <nil>
	// consultant posts:read: allow (root grant held by alice)
	// consultant posts:update: deny
	// consultant posts:read: deny
}

// Sending a wire needs two approvers, bound to the exact transfer.
func Example_approval() {
	ctx := context.Background()
	m := gk.New(memstore.New())

	m.CreateItem(ctx, gk.Item{Name: "wire:approve", Type: gk.PermissionType})
	m.CreateItem(ctx, gk.Item{Name: "wire:send", Type: gk.PermissionType,
		Approval: &gk.ApprovalPolicy{Required: 2, ApproverPermission: "wire:approve", TTL: time.Hour}})
	m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "wire:send"})
	m.Assign(ctx, gk.Assignment{Subject: "cfo", Item: "wire:approve"})
	m.Assign(ctx, gk.Assignment{Subject: "ceo", Item: "wire:approve"})

	req := gk.Request{Subject: "alice", Item: "wire:send", Params: map[string]any{"to": "acct-9", "amount": 50000}}
	d, _ := m.Check(ctx, req)
	fmt.Println("check:", d.Effect)

	r, _ := m.RequestApproval(ctx, req)
	m.Vote(ctx, r.ID, "cfo", true, "invoice matches")
	_, err := m.ConsumeApproval(ctx, r.ID, req)
	fmt.Println("one vote:", errors.Is(err, gk.ErrInsufficientApprovals))

	m.Vote(ctx, r.ID, "ceo", true, "")
	d, err = m.ConsumeApproval(ctx, r.ID, req)
	fmt.Println("two votes:", d.Effect, err)

	_, err = m.ConsumeApproval(ctx, r.ID, req)
	fmt.Println("replay:", errors.Is(err, gk.ErrApprovalClosed))
	// Output:
	// check: needs-approval
	// one vote: true
	// two votes: allow <nil>
	// replay: true
}
