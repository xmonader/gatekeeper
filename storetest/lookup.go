package storetest

import (
	"context"
	"testing"

	gk "github.com/xmonader/gatekeeper"
)

// RunLookup runs the reverse-lookup conformance tests: the Store's by-item
// queries and the Manager's Subjects, Permissions and Filter.
func RunLookup(t *testing.T, newStore Factory) {
	t.Run("StoreByItem", func(t *testing.T) { runStoreByItem(t, newStore) })
}

func runStoreByItem(t *testing.T, newStore Factory) {
	ctx := context.Background()
	s := newStore(t)
	mkItem(t, s, "a", gk.RoleType)
	mkItem(t, s, "b", gk.RoleType)
	mkItem(t, s, "unused", gk.RoleType)
	must(t, s.AddChild(ctx, "a", "b"))

	// IDs sort opposite to creation time so the ordering rule is observable.
	asg := func(id, subj, item string, min int) {
		must(t, s.CreateAssignment(ctx, gk.Assignment{ID: id, Subject: subj, Item: item, CreatedAt: ts(min)}))
	}
	asg("z1", "u1", "a", 1)
	asg("y2", "u2", "a", 2)
	asg("x3", "u3", "a", 2) // same CreatedAt as y2: ID breaks the tie
	asg("w4", "u1", "b", 3)
	del := func(id, from, to, item string, min int) {
		must(t, s.CreateDelegation(ctx, gk.Delegation{ID: id, Delegator: from, Delegate: to, Item: item, CreatedAt: ts(min)}))
	}
	del("d2", "u1", "u4", "a", 2)
	del("d1", "u1", "u5", "a", 1)
	del("d3", "u1", "u4", "b", 1)

	got, err := s.AssignmentsByItem(ctx, "a")
	must(t, err)
	if g := ids(got); !equalStrings(g, []string{"z1", "x3", "y2"}) {
		t.Fatalf("AssignmentsByItem(a) = %v, want [z1 x3 y2] (exact item, CreatedAt then ID)", g)
	}
	got, err = s.AssignmentsByItem(ctx, "b")
	must(t, err)
	if g := ids(got); !equalStrings(g, []string{"w4"}) {
		t.Fatalf("AssignmentsByItem(b) = %v, want [w4]", g)
	}
	for _, name := range []string{"unused", "missing"} {
		got, err = s.AssignmentsByItem(ctx, name)
		if err != nil || len(got) != 0 {
			t.Fatalf("AssignmentsByItem(%s) = %v, %v; want empty", name, got, err)
		}
		ds, err := s.DelegationsByItem(ctx, name)
		if err != nil || len(ds) != 0 {
			t.Fatalf("DelegationsByItem(%s) = %v, %v; want empty", name, ds, err)
		}
	}
	ds, err := s.DelegationsByItem(ctx, "a")
	must(t, err)
	if g := delIDs(ds); !equalStrings(g, []string{"d1", "d2"}) {
		t.Fatalf("DelegationsByItem(a) = %v, want [d1 d2]", g)
	}
	if !delegationEqual(ds[0], gk.Delegation{ID: "d1", Delegator: "u1", Delegate: "u5", Item: "a", CreatedAt: ts(1)}) {
		t.Fatalf("DelegationsByItem returned a mangled row: %+v", ds[0])
	}

	// The index must follow deletes.
	must(t, s.DeleteAssignment(ctx, "z1"))
	must(t, s.DeleteDelegation(ctx, "d1"))
	got, _ = s.AssignmentsByItem(ctx, "a")
	ds, _ = s.DelegationsByItem(ctx, "a")
	if !equalStrings(ids(got), []string{"x3", "y2"}) || !equalStrings(delIDs(ds), []string{"d2"}) {
		t.Fatalf("after delete: assignments %v delegations %v", ids(got), delIDs(ds))
	}
	must(t, s.DeleteItem(ctx, "a"))
	got, _ = s.AssignmentsByItem(ctx, "a")
	ds, _ = s.DelegationsByItem(ctx, "a")
	if len(got) != 0 || len(ds) != 0 {
		t.Fatalf("after DeleteItem: assignments %v delegations %v", ids(got), delIDs(ds))
	}
	// Recreating the item must not resurrect old rows.
	mkItem(t, s, "a", gk.RoleType)
	got, _ = s.AssignmentsByItem(ctx, "a")
	if len(got) != 0 {
		t.Fatalf("recreated item has stale assignments %v", ids(got))
	}
	got, _ = s.AssignmentsByItem(ctx, "b")
	if !equalStrings(ids(got), []string{"w4"}) {
		t.Fatalf("unrelated item lost rows: %v", ids(got))
	}
}

func delIDs(ds []gk.Delegation) []string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = d.ID
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
