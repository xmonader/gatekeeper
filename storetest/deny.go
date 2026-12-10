package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
)

// deny creates a deny assignment.
func (e *env) deny(a gk.Assignment) gk.Assignment {
	e.t.Helper()
	a.Deny = true
	return e.assign(a)
}

// RunDeny checks explicit deny assignments end to end against the backend.
func RunDeny(t *testing.T, newStore Factory) {
	t.Run("DenyBeatsDirectAllow", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "posts:read"})
		e.expect(gk.Allow, "alice", "posts:read", "")
		d := e.deny(gk.Assignment{Subject: "alice", Item: "posts:read"})
		e.expect(gk.Deny, "alice", "posts:read", "")
		e.expect(gk.Deny, "bob", "posts:read", "")
		must(t, e.m.Revoke(e.ctx, d.ID))
		e.expect(gk.Allow, "alice", "posts:read", "")
	})

	t.Run("DenyOnParentRoleCoversChildren", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "admin"})
		e.deny(gk.Assignment{Subject: "alice", Item: "editor"})
		e.expect(gk.Deny, "alice", "editor", "")
		e.expect(gk.Deny, "alice", "posts:update", "")
		e.expect(gk.Deny, "alice", "posts:read", "")
		e.expect(gk.Allow, "alice", "users:manage", "")
		e.expect(gk.Allow, "alice", "admin", "")
	})

	t.Run("DenyOnChildSparesParentAndSiblings", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.role("finance")
		e.perm("billing:refund", "billing:read", "billing:export")
		e.child("finance", "billing:refund", "billing:read", "billing:export")
		e.assign(gk.Assignment{Subject: "bob", Item: "finance"})
		e.deny(gk.Assignment{Subject: "bob", Item: "billing:refund"})
		e.expect(gk.Deny, "bob", "billing:refund", "")
		e.expect(gk.Allow, "bob", "billing:read", "")
		e.expect(gk.Allow, "bob", "billing:export", "")
		e.expect(gk.Allow, "bob", "finance", "")
	})

	t.Run("DenyDoesNotGrantAnything", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.deny(gk.Assignment{Subject: "alice", Item: "editor"})
		for _, item := range []string{"editor", "posts:update", "posts:read", "admin", "users:manage"} {
			e.expect(gk.Deny, "alice", item, "")
		}
		// A pre-emptive deny is also invisible to a later grant elsewhere.
		e.assign(gk.Assignment{Subject: "alice", Item: "users:manage"})
		e.expect(gk.Allow, "alice", "users:manage", "")
		e.expect(gk.Deny, "alice", "posts:read", "")
	})

	t.Run("DenyDomainScoping", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor"})
		e.deny(gk.Assignment{Subject: "alice", Item: "editor", Domain: "acme"})
		e.expect(gk.Deny, "alice", "posts:read", "acme")
		e.expect(gk.Allow, "alice", "posts:read", "globex")
		e.expect(gk.Allow, "alice", "posts:read", "")

		e.assign(gk.Assignment{Subject: "carol", Item: "editor", Domain: "acme"})
		e.assign(gk.Assignment{Subject: "carol", Item: "editor", Domain: "globex"})
		e.deny(gk.Assignment{Subject: "carol", Item: "editor"}) // global deny
		e.expect(gk.Deny, "carol", "posts:read", "acme")
		e.expect(gk.Deny, "carol", "posts:read", "globex")
		e.expect(gk.Deny, "carol", "posts:read", "elsewhere")
	})

	t.Run("DenyWindow", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor"})
		e.deny(gk.Assignment{Subject: "alice", Item: "editor", Window: gk.Window{NotAfter: ts(30)}})
		e.expect(gk.Deny, "alice", "posts:read", "")
		e.clock.Set(ts(30))
		e.expect(gk.Allow, "alice", "posts:read", "")

		e.assign(gk.Assignment{Subject: "bob", Item: "editor"})
		e.deny(gk.Assignment{Subject: "bob", Item: "editor", Window: gk.Window{NotBefore: ts(60)}})
		e.expect(gk.Allow, "bob", "posts:read", "")
		e.clock.Set(ts(60))
		e.expect(gk.Deny, "bob", "posts:read", "")
	})

	t.Run("DenyRule", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		must(t, e.m.RegisterRule("from-vpn", func(_ context.Context, rc gk.RuleContext) (bool, error) {
			if rc.Assignment == nil || !rc.Assignment.Deny {
				return false, errors.New("expected the deny assignment in rule context")
			}
			return rc.Params["vpn"] == true, nil
		}))
		must(t, e.m.RegisterRule("errs", func(context.Context, gk.RuleContext) (bool, error) { return false, errors.New("db down") }))
		must(t, e.m.RegisterRule("panics", func(context.Context, gk.RuleContext) (bool, error) { panic("bug") }))

		e.assign(gk.Assignment{Subject: "alice", Item: "editor"})
		e.deny(gk.Assignment{Subject: "alice", Item: "posts:update", Rule: "from-vpn"})
		if e.decide("alice", "posts:update", "", map[string]any{"vpn": true}).Allowed() {
			t.Fatal("deny rule true: must deny")
		}
		if !e.decide("alice", "posts:update", "", map[string]any{"vpn": false}).Allowed() {
			t.Fatal("deny rule false: deny must not apply")
		}

		for _, rule := range []string{"errs", "panics"} {
			who := "u-" + rule
			e.assign(gk.Assignment{Subject: who, Item: "editor"})
			e.deny(gk.Assignment{Subject: who, Item: "posts:update", Rule: rule})
			e.expect(gk.Deny, who, "posts:update", "")
			e.expect(gk.Deny, who, "posts:read", "")
			e.expect(gk.Allow, who, "editor", "")
		}

		// A process that never registered the rule must still deny.
		e.assign(gk.Assignment{Subject: "dave", Item: "editor"})
		e.deny(gk.Assignment{Subject: "dave", Item: "posts:update", Rule: "from-vpn"})
		other := gk.New(e.m.Store(), gk.WithClock(e.clock.Now))
		d, err := other.Check(e.ctx, gk.Request{Subject: "dave", Item: "posts:update", Params: map[string]any{"vpn": false}})
		if err != nil || d.Effect != gk.Deny {
			t.Fatalf("unregistered deny rule: %v %v, want deny", d.Effect, err)
		}
	})

	t.Run("DenyIgnoresItemRulesOnPath", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.role("other")
		e.child("other", "posts:read")
		must(t, e.m.RegisterRule("never", func(context.Context, gk.RuleContext) (bool, error) { return false, nil }))
		_, err := e.m.UpdateItem(e.ctx, gk.Item{Name: "posts:update", Type: gk.PermissionType, Rule: "never"})
		must(t, err)
		// The only route from editor to posts:read crosses a failing item
		// rule, and "other" offers an alternate allow path.
		e.assign(gk.Assignment{Subject: "alice", Item: "other"})
		e.expect(gk.Allow, "alice", "posts:read", "")
		e.deny(gk.Assignment{Subject: "alice", Item: "editor"})
		e.expect(gk.Deny, "alice", "posts:read", "")
		e.expect(gk.Deny, "alice", "editor", "")
		e.expect(gk.Allow, "alice", "other", "")

		// A failing rule on the denied item itself does not hide the deny.
		_, err = e.m.UpdateItem(e.ctx, gk.Item{Name: "editor", Type: gk.RoleType, Rule: "never"})
		must(t, err)
		e.expect(gk.Deny, "alice", "posts:read", "")
	})

	t.Run("DenyNotDelegable", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		_, err := e.m.Assign(e.ctx, gk.Assignment{Subject: "alice", Item: "editor", Deny: true, Delegable: true})
		wantErr(t, err, gk.ErrInvalid)
		d := e.deny(gk.Assignment{Subject: "alice", Item: "editor"})
		got, err := e.m.Store().GetAssignment(e.ctx, d.ID)
		must(t, err)
		if !got.Deny || got.Delegable {
			t.Fatalf("stored deny = %+v", got)
		}
	})

	t.Run("DeniedDelegatorBreaksDelegation", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Delegable: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "editor"})
		must(t, err)
		e.expect(gk.Allow, "bob", "posts:read", "")

		d := e.deny(gk.Assignment{Subject: "alice", Item: "posts:read"})
		e.expect(gk.Deny, "alice", "posts:read", "")
		e.expect(gk.Deny, "bob", "posts:read", "")
		e.expect(gk.Allow, "alice", "posts:update", "")
		e.expect(gk.Allow, "bob", "posts:update", "")
		// A denied delegator cannot hand the item on either.
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "erin", Item: "posts:read"})
		wantErr(t, err, gk.ErrNotDelegable)

		must(t, e.m.Revoke(e.ctx, d.ID))
		e.expect(gk.Allow, "bob", "posts:read", "")
	})

	t.Run("DeniedMidChainDelegator", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Delegable: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "carol", Item: "editor", Redelegable: true})
		must(t, err)
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "carol", Delegate: "bob", Item: "editor"})
		must(t, err)
		e.expect(gk.Allow, "bob", "posts:read", "")

		e.deny(gk.Assignment{Subject: "carol", Item: "editor"})
		e.expect(gk.Deny, "bob", "posts:read", "")
		e.expect(gk.Deny, "carol", "posts:read", "")
		e.expect(gk.Allow, "alice", "posts:read", "")
	})

	t.Run("DeniedDelegatorViaOtherChainStillOpen", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		for _, who := range []string{"alice", "zed"} {
			e.assign(gk.Assignment{Subject: who, Item: "editor", Delegable: true})
			_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: who, Delegate: "bob", Item: "editor"})
			must(t, err)
		}
		e.deny(gk.Assignment{Subject: "alice", Item: "editor"})
		d := e.expect(gk.Allow, "bob", "posts:read", "")
		if d.Grant.Root().Holder != "zed" {
			t.Fatalf("granted via %q, want zed", d.Grant.Root().Holder)
		}
	})

	t.Run("DeniedDelegate", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Delegable: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "editor"})
		must(t, err)
		e.deny(gk.Assignment{Subject: "bob", Item: "posts:update"})
		e.expect(gk.Deny, "bob", "posts:update", "")
		e.expect(gk.Deny, "bob", "posts:read", "")
		e.expect(gk.Allow, "bob", "editor", "")
		e.expect(gk.Allow, "alice", "posts:update", "")
	})

	t.Run("DeniedApproverNotEligible", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}

		e.deny(gk.Assignment{Subject: "boss1", Item: "wire:approve", Domain: "acme"})
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "")
		wantErr(t, err, gk.ErrNotApprover)
		_, err = e.m.Vote(e.ctx, r.ID, "boss2", true, "")
		must(t, err)
		if _, err := e.m.ConsumeApproval(e.ctx, r.ID, req); err != nil {
			t.Fatalf("boss2 approval must count: %v", err)
		}
	})

	t.Run("ApproverDeniedAfterVoteLosesVote", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "")
		must(t, err)
		e.deny(gk.Assignment{Subject: "boss1", Item: "wire:approve", Domain: "acme"})
		st, err := e.m.GetApproval(e.ctx, r.ID)
		must(t, err)
		if st.Approvals != 0 {
			t.Fatalf("approvals = %d after approver denied, want 0", st.Approvals)
		}
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrInsufficientApprovals)
	})

	t.Run("DeniedDelegatedApproverNotEligible", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour, AllowDelegatedApprovers: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "boss1", Delegate: "deputy", Item: "wire:approve", Domain: "acme"})
		must(t, err)
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		e.deny(gk.Assignment{Subject: "boss1", Item: "wire:approve", Domain: "acme"})
		_, err = e.m.Vote(e.ctx, r.ID, "deputy", true, "")
		wantErr(t, err, gk.ErrNotApprover)
	})

	t.Run("DeniedRequesterCannotRequestOrConsume", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "")
		must(t, err)

		e.deny(gk.Assignment{Subject: "alice", Item: "wire:send", Domain: "acme"})
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrDenied)
		_, err = e.m.RequestApproval(e.ctx, req)
		wantErr(t, err, gk.ErrDenied)
		e.expect(gk.Deny, "alice", "wire:send", "acme")
		// The approval was not spent by the refused attempt.
		st, err := e.m.GetApproval(e.ctx, r.ID)
		must(t, err)
		if st.Request.Status != gk.ApprovalPending {
			t.Fatalf("status = %s, want pending", st.Request.Status)
		}
	})
}
