package gatekeeper_test

import (
	"context"
	"errors"
	"testing"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/memstore"
)

func TestDenyBeatsAllowAndGrantsNothing(t *testing.T) {
	ctx := context.Background()
	m := gk.New(memstore.New())
	for _, it := range []gk.Item{
		{Name: "finance", Type: gk.RoleType},
		{Name: "billing:refund", Type: gk.PermissionType},
		{Name: "billing:read", Type: gk.PermissionType},
	} {
		if _, err := m.CreateItem(ctx, it); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []string{"billing:refund", "billing:read"} {
		if err := m.AddChild(ctx, "finance", c); err != nil {
			t.Fatal(err)
		}
	}
	check := func(item string) gk.Effect {
		t.Helper()
		d, err := m.Check(ctx, gk.Request{Subject: "bob", Item: item})
		if err != nil {
			t.Fatal(err)
		}
		return d.Effect
	}
	if _, err := m.Assign(ctx, gk.Assignment{Subject: "bob", Item: "billing:refund", Deny: true}); err != nil {
		t.Fatal(err)
	}
	if got := check("billing:refund"); got != gk.Deny {
		t.Fatalf("deny alone: %v", got)
	}
	if _, err := m.Assign(ctx, gk.Assignment{Subject: "bob", Item: "finance"}); err != nil {
		t.Fatal(err)
	}
	if got := check("billing:refund"); got != gk.Deny {
		t.Fatalf("denied permission via role: %v", got)
	}
	if got := check("billing:read"); got != gk.Allow {
		t.Fatalf("sibling permission: %v", got)
	}
	_, err := m.Assign(ctx, gk.Assignment{Subject: "bob", Item: "finance", Deny: true, Delegable: true})
	if !errors.Is(err, gk.ErrInvalid) {
		t.Fatalf("delegable deny: %v", err)
	}
}
