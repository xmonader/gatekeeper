// Package storetest is the conformance suite every gatekeeper.Store must
// pass. Backends call Run from their own tests with a factory that returns
// a fresh, empty store.
package storetest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
)

// Factory returns a new, empty store. It should register cleanup with t.
type Factory func(t *testing.T) gk.Store

// Run executes the full conformance suite: storage contract tests and
// end-to-end Manager scenarios.
func Run(t *testing.T, newStore Factory) {
	t.Run("Store", func(t *testing.T) { RunStore(t, newStore) })
	t.Run("Manager", func(t *testing.T) { RunManager(t, newStore) })
	t.Run("Audit", func(t *testing.T) { RunAudit(t, newStore) })
	t.Run("Deny", func(t *testing.T) { RunDeny(t, newStore) })
	t.Run("Lookup", func(t *testing.T) { RunLookup(t, newStore) })
}

var base = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func ts(min int) time.Time { return base.Add(time.Duration(min) * time.Minute) }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got error %v, want %v", err, target)
	}
}

func mkItem(t *testing.T, s gk.Store, name string, typ gk.ItemType) {
	t.Helper()
	must(t, s.CreateItem(context.Background(), gk.Item{Name: name, Type: typ, CreatedAt: base, UpdatedAt: base}))
}

// RunStore checks the storage contract.
func RunStore(t *testing.T, newStore Factory) {
	ctx := context.Background()

	t.Run("ItemCRUD", func(t *testing.T) {
		s := newStore(t)
		it := gk.Item{
			Name: "wire:send", Type: gk.PermissionType, Description: "send wires", Rule: "biz-hours",
			Approval:  &gk.ApprovalPolicy{Required: 2, ApproverPermission: "wire:approve", TTL: time.Hour, AllowDelegatedApprovers: true, Veto: true},
			CreatedAt: ts(0), UpdatedAt: ts(1),
		}
		must(t, s.CreateItem(ctx, it))
		wantErr(t, s.CreateItem(ctx, it), gk.ErrExists)
		got, err := s.GetItem(ctx, "wire:send")
		must(t, err)
		if !itemEqual(got, it) {
			t.Fatalf("GetItem = %+v, want %+v", got, it)
		}
		got.Approval.Required = 99
		again, _ := s.GetItem(ctx, "wire:send")
		if again.Approval.Required != 2 {
			t.Fatal("store returned shared mutable approval policy")
		}
		it.Description, it.Approval = "changed", nil
		must(t, s.UpdateItem(ctx, it))
		got, _ = s.GetItem(ctx, "wire:send")
		if got.Description != "changed" || got.Approval != nil {
			t.Fatalf("UpdateItem not applied: %+v", got)
		}
		wantErr(t, s.UpdateItem(ctx, gk.Item{Name: "missing", Type: gk.RoleType}), gk.ErrNotFound)
		_, err = s.GetItem(ctx, "missing")
		wantErr(t, err, gk.ErrNotFound)
		wantErr(t, s.DeleteItem(ctx, "missing"), gk.ErrNotFound)
	})

	t.Run("ListItemsSorted", func(t *testing.T) {
		s := newStore(t)
		for _, n := range []string{"c", "a", "b"} {
			mkItem(t, s, n, gk.RoleType)
		}
		items, err := s.ListItems(ctx)
		must(t, err)
		var names []string
		for _, it := range items {
			names = append(names, it.Name)
		}
		if !reflect.DeepEqual(names, []string{"a", "b", "c"}) {
			t.Fatalf("ListItems order = %v", names)
		}
	})

	t.Run("Hierarchy", func(t *testing.T) {
		s := newStore(t)
		for _, n := range []string{"admin", "editor", "read", "write"} {
			mkItem(t, s, n, gk.RoleType)
		}
		must(t, s.AddChild(ctx, "admin", "editor"))
		must(t, s.AddChild(ctx, "editor", "write"))
		must(t, s.AddChild(ctx, "editor", "read"))
		wantErr(t, s.AddChild(ctx, "admin", "editor"), gk.ErrExists)
		wantErr(t, s.AddChild(ctx, "admin", "nope"), gk.ErrNotFound)
		wantErr(t, s.AddChild(ctx, "nope", "admin"), gk.ErrNotFound)
		wantErr(t, s.AddChild(ctx, "admin", "admin"), gk.ErrCycle)
		wantErr(t, s.AddChild(ctx, "read", "admin"), gk.ErrCycle)
		must(t, s.AddChild(ctx, "admin", "read")) // diamond is fine

		kids, err := s.Children(ctx, "editor")
		must(t, err)
		if !reflect.DeepEqual(kids, []string{"read", "write"}) {
			t.Fatalf("Children = %v", kids)
		}
		parents, err := s.Parents(ctx, "read")
		must(t, err)
		if !reflect.DeepEqual(parents, []string{"admin", "editor"}) {
			t.Fatalf("Parents = %v", parents)
		}
		none, err := s.Children(ctx, "read")
		must(t, err)
		if len(none) != 0 {
			t.Fatalf("leaf Children = %v", none)
		}

		must(t, s.RemoveChild(ctx, "admin", "read"))
		wantErr(t, s.RemoveChild(ctx, "admin", "read"), gk.ErrNotFound)

		must(t, s.DeleteItem(ctx, "editor"))
		kids, _ = s.Children(ctx, "admin")
		parents, _ = s.Parents(ctx, "write")
		if len(kids) != 0 || len(parents) != 0 {
			t.Fatalf("DeleteItem left edges: children(admin)=%v parents(write)=%v", kids, parents)
		}
	})

	t.Run("ConcurrentAddChildNeverCycles", func(t *testing.T) {
		s := newStore(t)
		mkItem(t, s, "x", gk.RoleType)
		mkItem(t, s, "y", gk.RoleType)
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, e := range [][2]string{{"x", "y"}, {"y", "x"}} {
			wg.Add(1)
			go func(i int, e [2]string) {
				defer wg.Done()
				errs[i] = s.AddChild(ctx, e[0], e[1])
			}(i, e)
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			if err == nil {
				ok++
			} else if !errors.Is(err, gk.ErrCycle) && !errors.Is(err, gk.ErrConflict) {
				t.Fatalf("unexpected error: %v", err)
			}
		}
		if ok != 1 {
			t.Fatalf("expected exactly one edge to win, got %d (errs %v)", ok, errs)
		}
	})

	policy := &gk.ApprovalPolicy{Required: 1, ApproverPermission: "approve", TTL: time.Hour}

	// The store itself must refuse these: a check made by the caller before
	// the mutation can be overtaken by a concurrent writer.
	t.Run("ProtectedItemStaysLeaf", func(t *testing.T) {
		s := newStore(t)
		mkItem(t, s, "parent", gk.PermissionType)
		mkItem(t, s, "child", gk.PermissionType)
		protected := gk.Item{Name: "parent", Type: gk.PermissionType, Approval: policy, CreatedAt: base, UpdatedAt: base}

		must(t, s.AddChild(ctx, "parent", "child"))
		before, err := s.LatestAuditSeq(ctx)
		must(t, err)
		wantErr(t, s.UpdateItem(ctx, protected), gk.ErrInvalid)
		got, err := s.GetItem(ctx, "parent")
		must(t, err)
		if got.Approval != nil {
			t.Fatal("rejected UpdateItem still stored the approval policy")
		}

		must(t, s.RemoveChild(ctx, "parent", "child"))
		must(t, s.UpdateItem(ctx, protected))
		wantErr(t, s.AddChild(ctx, "parent", "child"), gk.ErrInvalid)
		kids, err := s.Children(ctx, "parent")
		must(t, err)
		if len(kids) != 0 {
			t.Fatalf("rejected AddChild still stored the edge: %v", kids)
		}
		after, err := s.LatestAuditSeq(ctx)
		must(t, err)
		if after != before+2 {
			t.Fatalf("audit seq went from %d to %d, want exactly the two successful mutations", before, after)
		}
	})

	t.Run("PermissionCannotContainRole", func(t *testing.T) {
		s := newStore(t)
		mkItem(t, s, "perm", gk.PermissionType)
		mkItem(t, s, "role", gk.RoleType)
		wantErr(t, s.AddChild(ctx, "perm", "role"), gk.ErrInvalid)
	})

	t.Run("ConcurrentProtectAndAddChild", func(t *testing.T) {
		s := newStore(t)
		for i := range 50 {
			parent, child := fmt.Sprintf("parent%d", i), fmt.Sprintf("child%d", i)
			mkItem(t, s, parent, gk.PermissionType)
			mkItem(t, s, child, gk.PermissionType)
			start := make(chan struct{})
			errs := make([]error, 2)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				errs[0] = s.UpdateItem(ctx, gk.Item{Name: parent, Type: gk.PermissionType, Approval: policy, CreatedAt: base, UpdatedAt: base})
			}()
			go func() {
				defer wg.Done()
				<-start
				errs[1] = s.AddChild(ctx, parent, child)
			}()
			close(start)
			wg.Wait()
			won := 0
			for _, err := range errs {
				if err == nil {
					won++
				} else if !errors.Is(err, gk.ErrInvalid) {
					t.Fatalf("round %d: unexpected error: %v", i, err)
				}
			}
			if won != 1 {
				t.Fatalf("round %d: %d of the two writes succeeded, want exactly 1 (errs %v)", i, won, errs)
			}
		}
	})

	t.Run("Assignments", func(t *testing.T) {
		s := newStore(t)
		mkItem(t, s, "admin", gk.RoleType)
		a1 := gk.Assignment{ID: "a1", Subject: "alice", Item: "admin", Domain: "acme",
			Window: gk.Window{NotBefore: ts(0), NotAfter: ts(60)}, Rule: "r", Delegable: true, CreatedAt: ts(2)}
		a2 := gk.Assignment{ID: "a2", Subject: "alice", Item: "admin", CreatedAt: ts(1)}
		a3 := gk.Assignment{ID: "a3", Subject: "bob", Item: "admin", Domain: "acme", Rule: "r", Deny: true, CreatedAt: ts(0)}
		for _, a := range []gk.Assignment{a1, a2, a3} {
			must(t, s.CreateAssignment(ctx, a))
		}
		wantErr(t, s.CreateAssignment(ctx, a1), gk.ErrExists)
		wantErr(t, s.CreateAssignment(ctx, gk.Assignment{ID: "x", Subject: "s", Item: "nope", CreatedAt: base}), gk.ErrNotFound)

		got, err := s.GetAssignment(ctx, "a1")
		must(t, err)
		if !assignmentEqual(got, a1) {
			t.Fatalf("GetAssignment = %+v, want %+v", got, a1)
		}
		got3, err := s.GetAssignment(ctx, "a3")
		must(t, err)
		if !assignmentEqual(got3, a3) || !got3.Deny {
			t.Fatalf("deny GetAssignment = %+v, want %+v", got3, a3)
		}
		as, err := s.AssignmentsBySubject(ctx, "alice")
		must(t, err)
		if len(as) != 2 || as[0].ID != "a2" || as[1].ID != "a1" {
			t.Fatalf("AssignmentsBySubject order = %v", ids(as))
		}
		all, _ := s.ListAssignments(ctx)
		if fmt.Sprint(ids(all)) != "[a3 a2 a1]" {
			t.Fatalf("ListAssignments order = %v", ids(all))
		}
		must(t, s.DeleteAssignment(ctx, "a2"))
		wantErr(t, s.DeleteAssignment(ctx, "a2"), gk.ErrNotFound)
		_, err = s.GetAssignment(ctx, "a2")
		wantErr(t, err, gk.ErrNotFound)

		must(t, s.DeleteItem(ctx, "admin"))
		all, _ = s.ListAssignments(ctx)
		if len(all) != 0 {
			t.Fatalf("DeleteItem left assignments %v", ids(all))
		}
	})

	t.Run("Delegations", func(t *testing.T) {
		s := newStore(t)
		mkItem(t, s, "deploy", gk.PermissionType)
		d1 := gk.Delegation{ID: "d1", Delegator: "alice", Delegate: "carol", Item: "deploy", Domain: "acme",
			Window: gk.Window{NotAfter: ts(30)}, Redelegable: true, CreatedAt: ts(1)}
		d2 := gk.Delegation{ID: "d2", Delegator: "bob", Delegate: "carol", Item: "deploy", CreatedAt: ts(0)}
		must(t, s.CreateDelegation(ctx, d1))
		must(t, s.CreateDelegation(ctx, d2))
		wantErr(t, s.CreateDelegation(ctx, d1), gk.ErrExists)
		wantErr(t, s.CreateDelegation(ctx, gk.Delegation{ID: "x", Delegator: "a", Delegate: "b", Item: "nope", CreatedAt: base}), gk.ErrNotFound)

		got, err := s.GetDelegation(ctx, "d1")
		must(t, err)
		if !delegationEqual(got, d1) {
			t.Fatalf("GetDelegation = %+v, want %+v", got, d1)
		}
		to, _ := s.DelegationsTo(ctx, "carol")
		if len(to) != 2 || to[0].ID != "d2" {
			t.Fatalf("DelegationsTo order wrong: %+v", to)
		}
		from, _ := s.DelegationsFrom(ctx, "alice")
		if len(from) != 1 || from[0].ID != "d1" {
			t.Fatalf("DelegationsFrom = %+v", from)
		}
		all, _ := s.ListDelegations(ctx)
		if len(all) != 2 {
			t.Fatalf("ListDelegations = %+v", all)
		}
		must(t, s.DeleteDelegation(ctx, "d2"))
		wantErr(t, s.DeleteDelegation(ctx, "d2"), gk.ErrNotFound)
		must(t, s.DeleteItem(ctx, "deploy"))
		all, _ = s.ListDelegations(ctx)
		if len(all) != 0 {
			t.Fatalf("DeleteItem left delegations %+v", all)
		}
	})

	t.Run("ApprovalRequests", func(t *testing.T) {
		s := newStore(t)
		wantErr(t, s.CreateApprovalRequest(ctx, gk.ApprovalRequest{ID: "r0", Requester: "a", Permission: "wire:send",
			Status: gk.ApprovalPending, CreatedAt: ts(0), ExpiresAt: ts(1)}), gk.ErrNotFound)
		mkItem(t, s, "wire:send", gk.PermissionType)
		r := gk.ApprovalRequest{ID: "r1", Requester: "alice", Permission: "wire:send", Domain: "acme",
			ParamsDigest: "abc", Status: gk.ApprovalPending, CreatedAt: ts(0), ExpiresAt: ts(60)}
		must(t, s.CreateApprovalRequest(ctx, r))
		wantErr(t, s.CreateApprovalRequest(ctx, r), gk.ErrExists)
		got, err := s.GetApprovalRequest(ctx, "r1")
		must(t, err)
		if !requestEqual(got, r) {
			t.Fatalf("GetApprovalRequest = %+v, want %+v", got, r)
		}
		_, err = s.GetApprovalRequest(ctx, "nope")
		wantErr(t, err, gk.ErrNotFound)

		must(t, s.AddVote(ctx, gk.Vote{RequestID: "r1", Approver: "zed", Approve: true, Comment: "ok", At: ts(2)}))
		must(t, s.AddVote(ctx, gk.Vote{RequestID: "r1", Approver: "bob", Approve: false, At: ts(1)}))
		wantErr(t, s.AddVote(ctx, gk.Vote{RequestID: "r1", Approver: "bob", Approve: true, At: ts(3)}), gk.ErrExists)
		wantErr(t, s.AddVote(ctx, gk.Vote{RequestID: "nope", Approver: "bob", At: ts(3)}), gk.ErrNotFound)
		votes, err := s.Votes(ctx, "r1")
		must(t, err)
		if len(votes) != 2 || votes[0].Approver != "bob" || votes[1].Comment != "ok" || !votes[1].Approve || !votes[1].At.Equal(ts(2)) {
			t.Fatalf("Votes = %+v", votes)
		}

		wantErr(t, s.TransitionApprovalRequest(ctx, "r1", gk.ApprovalConsumed, gk.ApprovalRejected, ts(5)), gk.ErrConflict)
		must(t, s.TransitionApprovalRequest(ctx, "r1", gk.ApprovalPending, gk.ApprovalConsumed, ts(5)))
		wantErr(t, s.TransitionApprovalRequest(ctx, "r1", gk.ApprovalPending, gk.ApprovalConsumed, ts(6)), gk.ErrConflict)
		wantErr(t, s.TransitionApprovalRequest(ctx, "nope", gk.ApprovalPending, gk.ApprovalConsumed, ts(6)), gk.ErrNotFound)
		got, _ = s.GetApprovalRequest(ctx, "r1")
		if got.Status != gk.ApprovalConsumed || !got.ClosedAt.Equal(ts(5)) {
			t.Fatalf("after transition: %+v", got)
		}

		must(t, s.DeleteItem(ctx, "wire:send"))
		_, err = s.GetApprovalRequest(ctx, "r1")
		wantErr(t, err, gk.ErrNotFound)
		votes, err = s.Votes(ctx, "r1")
		must(t, err)
		if len(votes) != 0 {
			t.Fatalf("DeleteItem left votes %+v", votes)
		}
	})

	t.Run("ConcurrentTransitionSingleWinner", func(t *testing.T) {
		s := newStore(t)
		mkItem(t, s, "p", gk.PermissionType)
		must(t, s.CreateApprovalRequest(ctx, gk.ApprovalRequest{ID: "r", Requester: "a", Permission: "p",
			Status: gk.ApprovalPending, CreatedAt: ts(0), ExpiresAt: ts(10)}))
		const n = 8
		var wg sync.WaitGroup
		results := make(chan error, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results <- s.TransitionApprovalRequest(ctx, "r", gk.ApprovalPending, gk.ApprovalConsumed, ts(1))
			}()
		}
		wg.Wait()
		close(results)
		wins := 0
		for err := range results {
			if err == nil {
				wins++
			} else if !errors.Is(err, gk.ErrConflict) {
				t.Fatalf("unexpected error: %v", err)
			}
		}
		if wins != 1 {
			t.Fatalf("%d transitions won, want exactly 1", wins)
		}
	})
}

func ids(as []gk.Assignment) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.ID
	}
	return out
}

func timesEqual(a, b time.Time) bool { return a.Equal(b) }

func windowEqual(a, b gk.Window) bool {
	return timesEqual(a.NotBefore, b.NotBefore) && timesEqual(a.NotAfter, b.NotAfter)
}

func itemEqual(a, b gk.Item) bool {
	if (a.Approval == nil) != (b.Approval == nil) || (a.Approval != nil && *a.Approval != *b.Approval) {
		return false
	}
	return a.Name == b.Name && a.Type == b.Type && a.Description == b.Description && a.Rule == b.Rule &&
		timesEqual(a.CreatedAt, b.CreatedAt) && timesEqual(a.UpdatedAt, b.UpdatedAt)
}

func assignmentEqual(a, b gk.Assignment) bool {
	return a.ID == b.ID && a.Subject == b.Subject && a.Item == b.Item && a.Domain == b.Domain &&
		windowEqual(a.Window, b.Window) && a.Rule == b.Rule && a.Delegable == b.Delegable && a.Deny == b.Deny &&
		timesEqual(a.CreatedAt, b.CreatedAt)
}

func delegationEqual(a, b gk.Delegation) bool {
	return a.ID == b.ID && a.Delegator == b.Delegator && a.Delegate == b.Delegate && a.Item == b.Item &&
		a.Domain == b.Domain && windowEqual(a.Window, b.Window) && a.Redelegable == b.Redelegable &&
		timesEqual(a.CreatedAt, b.CreatedAt)
}

func requestEqual(a, b gk.ApprovalRequest) bool {
	return a.ID == b.ID && a.Requester == b.Requester && a.Permission == b.Permission && a.Domain == b.Domain &&
		a.ParamsDigest == b.ParamsDigest && a.Status == b.Status && timesEqual(a.CreatedAt, b.CreatedAt) &&
		timesEqual(a.ExpiresAt, b.ExpiresAt) && timesEqual(a.ClosedAt, b.ClosedAt)
}
