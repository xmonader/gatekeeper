package gatekeeper_test

import (
	"context"
	"errors"
	"testing"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/memstore"
)

// Delegate skips rules, so a deny whose rule cannot be evaluated without
// params must not block it: the delegate is re-checked live, deny included.
func TestDelegateNotBlockedByRuleLimitedDeny(t *testing.T) {
	ctx := context.Background()
	m := gk.New(memstore.New())
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(m.RegisterRule("big", func(_ context.Context, rc gk.RuleContext) (bool, error) {
		n, _ := rc.Params["amount"].(int)
		return n > 1000, nil
	}))
	_, err := m.CreateItem(ctx, gk.Item{Name: "pay", Type: gk.PermissionType})
	must(err)
	_, err = m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "pay", Delegable: true})
	must(err)
	_, err = m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "pay", Deny: true, Rule: "big"})
	must(err)
	d, err := m.Check(ctx, gk.Request{Subject: "alice", Item: "pay", Params: map[string]any{"amount": 5}})
	must(err)
	if !d.Allowed() {
		t.Fatal("setup: small payment must be allowed")
	}
	_, err = m.Delegate(ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "pay"})
	if errors.Is(err, gk.ErrNotDelegable) {
		t.Fatalf("Delegate refused although alice may pay small amounts: %v", err)
	}
}

// Allow guarded by "own post"; deny guarded by "frozen". The post is not
// owned and the account is not frozen. With the right post, alice would be
// allowed, so Subjects must list her as conditional.
func TestConditionalKeepsSubjectWithRuleLimitedDeny(t *testing.T) {
	ctx := context.Background()
	m := gk.New(memstore.New())
	_ = m.RegisterRule("own", func(_ context.Context, rc gk.RuleContext) (bool, error) { return rc.Params["owner"] == rc.Actor, nil })
	_ = m.RegisterRule("frozen", func(_ context.Context, rc gk.RuleContext) (bool, error) { return rc.Params["frozen"] == true, nil })
	_, _ = m.CreateItem(ctx, gk.Item{Name: "post:edit", Type: gk.PermissionType})
	_, _ = m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "post:edit", Rule: "own"})
	_, _ = m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "post:edit", Rule: "frozen", Deny: true})
	p := map[string]any{"owner": "bob", "frozen": false}
	d, _ := m.Check(ctx, gk.Request{Subject: "alice", Item: "post:edit", Params: p})
	if d.Allowed() {
		t.Fatal("setup")
	}
	got, err := m.Subjects(ctx, "post:edit", "", gk.LookupOptions{Params: p, IncludeConditional: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Conditional {
		t.Fatalf("want alice conditional, got %+v", got)
	}
}
