package storetest

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
)

// RunAudit checks the audit log contract: every successful mutation leaves
// exactly one entry, failed ones leave none, Seq only grows, and the query,
// retention and revision APIs behave.
func RunAudit(t *testing.T, newStore Factory) {
	t.Run("EveryMutationOneEntry", func(t *testing.T) { auditEveryMutation(t, newStore) })
	t.Run("FailedMutationsWriteNothing", func(t *testing.T) { auditFailures(t, newStore) })
	t.Run("FiltersAndPaging", func(t *testing.T) { auditFilters(t, newStore) })
	t.Run("PruneKeepsSeqMonotonic", func(t *testing.T) { auditPrune(t, newStore) })
	t.Run("ConcurrentSeqsUnique", func(t *testing.T) { auditConcurrent(t, newStore) })
	t.Run("ActorAndTime", func(t *testing.T) { auditActorAndTime(t, newStore) })
}

func auditList(t *testing.T, ctx context.Context, m *gk.Manager, f gk.AuditFilter) []gk.AuditEntry {
	t.Helper()
	got, err := m.ListAudit(ctx, f)
	must(t, err)
	return got
}

// captured runs fn and returns the entries it produced. It checks that Seq
// strictly increases and that LatestAuditSeq moved to the last entry.
func captured(t *testing.T, e *env, fn func()) []gk.AuditEntry {
	t.Helper()
	before, err := e.m.LatestAuditSeq(e.ctx)
	must(t, err)
	e.clock.Advance(time.Minute)
	fn()
	got := auditList(t, e.ctx, e.m, gk.AuditFilter{AfterSeq: before})
	prev := before
	for _, en := range got {
		if en.Seq <= prev {
			t.Fatalf("seq %d not greater than %d", en.Seq, prev)
		}
		prev = en.Seq
	}
	after, err := e.m.LatestAuditSeq(e.ctx)
	must(t, err)
	if after != prev {
		t.Fatalf("LatestAuditSeq = %d, want %d (last entry)", after, prev)
	}
	return got
}

// one runs fn, expecting exactly one entry with the given identity, the
// env's actor and the Manager clock time.
func one(t *testing.T, e *env, action gk.AuditAction, subject, item, domain string, fn func()) gk.AuditEntry {
	t.Helper()
	got := captured(t, e, fn)
	if len(got) != 1 {
		t.Fatalf("%s: got %d audit entries, want 1: %+v", action, len(got), got)
	}
	checkEntry(t, e, got[0], action, subject, item, domain)
	return got[0]
}

func checkEntry(t *testing.T, e *env, en gk.AuditEntry, action gk.AuditAction, subject, item, domain string) {
	t.Helper()
	if en.Action != action || en.Subject != subject || en.Item != item || en.Domain != domain {
		t.Fatalf("entry = {%s subject=%q item=%q domain=%q}, want {%s %q %q %q}",
			en.Action, en.Subject, en.Item, en.Domain, action, subject, item, domain)
	}
	if en.Actor != "admin-1" {
		t.Fatalf("%s actor = %q, want admin-1", action, en.Actor)
	}
	if !en.At.Equal(e.clock.Now()) {
		t.Fatalf("%s at = %v, want manager clock %v", action, en.At, e.clock.Now())
	}
}

func decode[T any](t *testing.T, en gk.AuditEntry) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(en.Detail, &v); err != nil {
		t.Fatalf("%s detail %s: %v", en.Action, en.Detail, err)
	}
	return v
}

func actorEnv(t *testing.T, newStore Factory) *env {
	e := newEnv(t, newStore)
	e.ctx = gk.WithActor(e.ctx, "admin-1")
	return e
}

func auditEveryMutation(t *testing.T, newStore Factory) {
	e := actorEnv(t, newStore)
	ctx, m := e.ctx, e.m

	en := one(t, e, gk.AuditItemCreate, "", "admin", "", func() {
		_, err := m.CreateItem(ctx, gk.Item{Name: "admin", Type: gk.RoleType})
		must(t, err)
	})
	if it := decode[gk.Item](t, en); it.Name != "admin" || it.Type != gk.RoleType {
		t.Fatalf("create detail = %+v", it)
	}
	one(t, e, gk.AuditItemCreate, "", "docs:read", "", func() {
		_, err := m.CreateItem(ctx, gk.Item{Name: "docs:read", Type: gk.PermissionType})
		must(t, err)
	})

	en = one(t, e, gk.AuditItemUpdate, "", "docs:read", "", func() {
		_, err := m.UpdateItem(ctx, gk.Item{Name: "docs:read", Type: gk.PermissionType, Description: "read docs"})
		must(t, err)
	})
	if u := decode[gk.ItemUpdateDetail](t, en); u.Before.Description != "" || u.After.Description != "read docs" {
		t.Fatalf("update detail = %+v", u)
	}

	en = one(t, e, gk.AuditEdgeAdd, "", "admin", "", func() { must(t, m.AddChild(ctx, "admin", "docs:read")) })
	if d := decode[gk.EdgeDetail](t, en); d.Parent != "admin" || d.Child != "docs:read" {
		t.Fatalf("edge detail = %+v", d)
	}
	one(t, e, gk.AuditEdgeRemove, "", "admin", "", func() { must(t, m.RemoveChild(ctx, "admin", "docs:read")) })
	one(t, e, gk.AuditEdgeAdd, "", "admin", "", func() { must(t, m.AddChild(ctx, "admin", "docs:read")) })

	window := gk.Window{NotAfter: ts(600)}
	var asg gk.Assignment
	en = one(t, e, gk.AuditAssignmentCreate, "alice", "docs:read", "acme", func() {
		asg = e.assign(gk.Assignment{Subject: "alice", Item: "docs:read", Domain: "acme", Window: window, Delegable: true, Rule: ""})
	})
	if a := decode[gk.Assignment](t, en); a.ID != asg.ID || !a.Delegable || !a.NotAfter.Equal(ts(600)) {
		t.Fatalf("assignment detail = %+v, want id %s delegable with window", a, asg.ID)
	}

	var del gk.Delegation
	en = one(t, e, gk.AuditDelegationCreate, "bob", "docs:read", "acme", func() {
		var err error
		del, err = m.Delegate(ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "docs:read", Domain: "acme", Redelegable: true})
		must(t, err)
	})
	if d := decode[gk.Delegation](t, en); d.ID != del.ID || d.Delegator != "alice" || !d.Redelegable {
		t.Fatalf("delegation detail = %+v", d)
	}
	en = one(t, e, gk.AuditDelegationDelete, "bob", "docs:read", "acme", func() { must(t, m.RevokeDelegation(ctx, del.ID)) })
	if d := decode[gk.Delegation](t, en); d.ID != del.ID || d.Delegator != "alice" {
		t.Fatalf("delegation delete detail = %+v", d)
	}
	one(t, e, gk.AuditDelegationCreate, "bob", "docs:read", "acme", func() {
		_, err := m.Delegate(ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "docs:read", Domain: "acme"})
		must(t, err)
	})

	one(t, e, gk.AuditAssignmentCreate, "carol", "docs:read", "acme", func() {
		e.assign(gk.Assignment{Subject: "carol", Item: "docs:read", Domain: "acme"})
	})
	en = one(t, e, gk.AuditAssignmentDelete, "alice", "docs:read", "acme", func() { must(t, m.Revoke(ctx, asg.ID)) })
	if a := decode[gk.Assignment](t, en); a.ID != asg.ID || !a.Delegable {
		t.Fatalf("assignment delete detail = %+v", a)
	}

	// Deleting an item cascades; one entry, and it says what went with it.
	en = one(t, e, gk.AuditItemDelete, "", "docs:read", "", func() { must(t, m.RemoveItem(ctx, "docs:read")) })
	d := decode[gk.ItemDeleteDetail](t, en)
	want := gk.CascadeCounts{Edges: 1, Assignments: 1, Delegations: 1}
	if d.Item.Name != "docs:read" || d.Cascaded != want {
		t.Fatalf("item delete detail = %+v, want cascade %+v", d, want)
	}
	// History outlives the item it describes.
	if got := auditList(t, ctx, m, gk.AuditFilter{Item: "docs:read"}); len(got) != 9 {
		t.Fatalf("entries for deleted item = %d, want 9", len(got))
	}

	// Approvals: request, vote, consume; then request, veto vote, reject.
	e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour, Veto: true})
	req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
	var r gk.ApprovalRequest
	en = one(t, e, gk.AuditApprovalRequest, "alice", "wire:send", "acme", func() {
		var err error
		r, err = m.RequestApproval(ctx, req)
		must(t, err)
	})
	if got := decode[gk.ApprovalRequest](t, en); got.ID != r.ID || got.Status != gk.ApprovalPending {
		t.Fatalf("request detail = %+v", got)
	}
	en = one(t, e, gk.AuditApprovalVote, "boss1", "wire:send", "acme", func() {
		_, err := m.Vote(ctx, r.ID, "boss1", true, "lgtm")
		must(t, err)
	})
	if v := decode[gk.VoteDetail](t, en); v.Vote.RequestID != r.ID || !v.Vote.Approve || v.Vote.Comment != "lgtm" || v.Permission != "wire:send" {
		t.Fatalf("vote detail = %+v", v)
	}
	en = one(t, e, gk.AuditApprovalConsume, "alice", "wire:send", "acme", func() {
		_, err := m.ConsumeApproval(ctx, r.ID, req)
		must(t, err)
	})
	if tr := decode[gk.TransitionDetail](t, en); tr.RequestID != r.ID || tr.From != "pending" || tr.To != "consumed" {
		t.Fatalf("consume detail = %+v", tr)
	}

	var r2 gk.ApprovalRequest
	one(t, e, gk.AuditApprovalRequest, "alice", "wire:send", "acme", func() {
		var err error
		r2, err = m.RequestApproval(ctx, req)
		must(t, err)
	})
	got := captured(t, e, func() {
		_, err := m.Vote(ctx, r2.ID, "boss2", false, "no")
		must(t, err)
	})
	if len(got) != 2 {
		t.Fatalf("veto vote produced %d entries, want vote + reject: %+v", len(got), got)
	}
	checkEntry(t, e, got[0], gk.AuditApprovalVote, "boss2", "wire:send", "acme")
	checkEntry(t, e, got[1], gk.AuditApprovalReject, "alice", "wire:send", "acme")
	if tr := decode[gk.TransitionDetail](t, got[1]); tr.To != "rejected" {
		t.Fatalf("reject detail = %+v", tr)
	}
}

func auditFailures(t *testing.T, newStore Factory) {
	e := actorEnv(t, newStore)
	ctx, m := e.ctx, e.m
	e.role("a", "b")
	e.perm("p")
	e.child("a", "b")
	asg := e.assign(gk.Assignment{Subject: "alice", Item: "p", Domain: "d"})
	e.wire(gk.ApprovalPolicy{Required: 2, ApproverPermission: "wire:approve", TTL: time.Hour})
	req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
	r, err := m.RequestApproval(ctx, req)
	must(t, err)
	_, err = m.Vote(ctx, r.ID, "boss1", true, "")
	must(t, err)
	s := m.Store()

	failures := []struct {
		name string
		want error
		fn   func() error
	}{
		{"CreateItem duplicate", gk.ErrExists, func() error { _, err := m.CreateItem(ctx, gk.Item{Name: "a", Type: gk.RoleType}); return err }},
		{"UpdateItem missing", gk.ErrNotFound, func() error { _, err := m.UpdateItem(ctx, gk.Item{Name: "zzz", Type: gk.RoleType}); return err }},
		{"DeleteItem missing", gk.ErrNotFound, func() error { return m.RemoveItem(ctx, "zzz") }},
		{"AddChild cycle", gk.ErrCycle, func() error { return m.AddChild(ctx, "b", "a") }},
		{"AddChild duplicate", gk.ErrExists, func() error { return m.AddChild(ctx, "a", "b") }},
		{"RemoveChild missing", gk.ErrNotFound, func() error { return m.RemoveChild(ctx, "b", "a") }},
		{"Assign missing item", gk.ErrNotFound, func() error {
			_, err := m.Assign(ctx, gk.Assignment{Subject: "x", Item: "zzz", Domain: "d"})
			return err
		}},
		{"CreateAssignment duplicate id", gk.ErrExists, func() error {
			return s.CreateAssignment(ctx, gk.Assignment{ID: asg.ID, Subject: "x", Item: "p", Domain: "d"})
		}},
		{"Revoke missing", gk.ErrNotFound, func() error { return m.Revoke(ctx, "zzz") }},
		{"Delegate not delegable", gk.ErrNotDelegable, func() error {
			_, err := m.Delegate(ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "p", Domain: "d"})
			return err
		}},
		{"CreateDelegation missing item", gk.ErrNotFound, func() error {
			return s.CreateDelegation(ctx, gk.Delegation{ID: "d1", Delegator: "x", Delegate: "y", Item: "zzz", Domain: "d"})
		}},
		{"RevokeDelegation missing", gk.ErrNotFound, func() error { return m.RevokeDelegation(ctx, "zzz") }},
		{"CreateApprovalRequest duplicate id", gk.ErrExists, func() error {
			return s.CreateApprovalRequest(ctx, gk.ApprovalRequest{ID: r.ID, Requester: "alice", Permission: "wire:send", Domain: "acme", Status: gk.ApprovalPending})
		}},
		{"Vote duplicate", gk.ErrExists, func() error { _, err := m.Vote(ctx, r.ID, "boss1", true, ""); return err }},
		{"AddVote missing request", gk.ErrNotFound, func() error {
			return s.AddVote(ctx, gk.Vote{RequestID: "zzz", Approver: "boss1", Approve: true, At: ts(0)})
		}},
		{"Transition conflict", gk.ErrConflict, func() error {
			return s.TransitionApprovalRequest(ctx, r.ID, gk.ApprovalConsumed, gk.ApprovalRejected, ts(0))
		}},
		{"Transition missing", gk.ErrNotFound, func() error {
			return s.TransitionApprovalRequest(ctx, "zzz", gk.ApprovalPending, gk.ApprovalConsumed, ts(0))
		}},
	}
	for _, f := range failures {
		before, err := m.LatestAuditSeq(ctx)
		must(t, err)
		wantErr(t, f.fn(), f.want)
		after, err := m.LatestAuditSeq(ctx)
		must(t, err)
		if after != before {
			t.Errorf("%s: LatestAuditSeq moved %d -> %d on a failed mutation", f.name, before, after)
		}
		if got := auditList(t, ctx, m, gk.AuditFilter{AfterSeq: before}); len(got) != 0 {
			t.Errorf("%s: failed mutation wrote %+v", f.name, got)
		}
	}
}

func auditFilters(t *testing.T, newStore Factory) {
	e := actorEnv(t, newStore)
	ctx, m := e.ctx, e.m
	e.perm("p1", "p2")
	for i := 0; i < 5; i++ {
		e.clock.Advance(time.Minute)
		e.assign(gk.Assignment{Subject: "alice", Item: "p1", Domain: "d"})
		e.assign(gk.Assignment{Subject: "bob", Item: "p2", Domain: "d"})
	}
	all := auditList(t, ctx, m, gk.AuditFilter{})
	if len(all) != 12 {
		t.Fatalf("total entries = %d, want 12", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i].Seq <= all[i-1].Seq {
			t.Fatalf("not ascending by seq at %d: %d then %d", i, all[i-1].Seq, all[i].Seq)
		}
	}

	count := func(name string, f gk.AuditFilter, want int) []gk.AuditEntry {
		t.Helper()
		got := auditList(t, ctx, m, f)
		if len(got) != want {
			t.Fatalf("%s: got %d entries, want %d", name, len(got), want)
		}
		return got
	}
	count("subject", gk.AuditFilter{Subject: "alice"}, 5)
	count("item", gk.AuditFilter{Item: "p2"}, 6) // create + 5 assignments
	count("action", gk.AuditFilter{Action: gk.AuditItemCreate}, 2)
	count("subject+item+action", gk.AuditFilter{Subject: "bob", Item: "p2", Action: gk.AuditAssignmentCreate}, 5)
	count("no match", gk.AuditFilter{Subject: "nobody"}, 0)

	// The item creates happened at ts(0); assignment pair i (1..5) at ts(i).
	count("since inclusive", gk.AuditFilter{Since: ts(4), Action: gk.AuditAssignmentCreate}, 4)
	count("until exclusive", gk.AuditFilter{Until: ts(4), Action: gk.AuditAssignmentCreate}, 6)
	count("window", gk.AuditFilter{Since: ts(3), Until: ts(5), Action: gk.AuditAssignmentCreate}, 4)

	// Page with AfterSeq and a small limit; the pages must tile the whole log.
	var paged []gk.AuditEntry
	var after uint64
	for pages := 0; ; pages++ {
		page := auditList(t, ctx, m, gk.AuditFilter{AfterSeq: after, Limit: 5})
		if len(page) == 0 {
			break
		}
		if len(page) > 5 || pages > 10 {
			t.Fatalf("page %d has %d entries", pages, len(page))
		}
		paged = append(paged, page...)
		after = page[len(page)-1].Seq
	}
	if len(paged) != len(all) {
		t.Fatalf("paged %d entries, want %d", len(paged), len(all))
	}
	for i := range all {
		if paged[i].Seq != all[i].Seq {
			t.Fatalf("page order differs at %d: %d vs %d", i, paged[i].Seq, all[i].Seq)
		}
	}
	// Paging composes with filters.
	first := count("filtered page", gk.AuditFilter{Subject: "alice", Limit: 2}, 2)
	rest := count("filtered rest", gk.AuditFilter{Subject: "alice", AfterSeq: first[1].Seq}, 3)
	if rest[0].Seq <= first[1].Seq {
		t.Fatal("filtered paging overlapped")
	}

	// Returned entries are copies: mutating one must not alter the log.
	all[0].Detail[0] = 'X'
	again := auditList(t, ctx, m, gk.AuditFilter{Limit: 1})
	if again[0].Detail[0] != '{' {
		t.Fatal("ListAudit returned shared Detail bytes")
	}
}

func auditPrune(t *testing.T, newStore Factory) {
	e := actorEnv(t, newStore)
	ctx, m := e.ctx, e.m
	for i := 0; i < 4; i++ {
		e.clock.Advance(time.Hour)
		e.perm(fmt.Sprintf("p%d", i)) // at ts(60), ts(120), ts(180), ts(240)
	}
	hi, err := m.LatestAuditSeq(ctx)
	must(t, err)
	if hi != 4 {
		t.Fatalf("LatestAuditSeq = %d, want 4", hi)
	}

	n, err := m.PruneAudit(ctx, ts(150)) // drops the entries at 60 and 120
	must(t, err)
	if n != 2 {
		t.Fatalf("pruned %d, want 2", n)
	}
	if got, _ := m.LatestAuditSeq(ctx); got != hi {
		t.Fatalf("LatestAuditSeq moved %d -> %d on prune", hi, got)
	}
	left := auditList(t, ctx, m, gk.AuditFilter{})
	if len(left) != 2 || left[0].Seq != 3 || left[1].Seq != 4 {
		t.Fatalf("after prune: %+v", left)
	}
	if n, err := m.PruneAudit(ctx, ts(150)); err != nil || n != 0 {
		t.Fatalf("second prune = %d, %v; want 0", n, err)
	}

	// Pruning everything must not let Seq restart.
	n, err = m.PruneAudit(ctx, ts(100000))
	must(t, err)
	if n != 2 || len(auditList(t, ctx, m, gk.AuditFilter{})) != 0 {
		t.Fatalf("prune all = %d", n)
	}
	if got, _ := m.LatestAuditSeq(ctx); got != hi {
		t.Fatalf("LatestAuditSeq after emptying = %d, want %d", got, hi)
	}
	e.perm("after-prune")
	got := auditList(t, ctx, m, gk.AuditFilter{})
	if len(got) != 1 || got[0].Seq != hi+1 {
		t.Fatalf("entry after emptying = %+v, want seq %d", got, hi+1)
	}
	// A consumer that remembered hi still sees the new entry.
	if got := auditList(t, ctx, m, gk.AuditFilter{AfterSeq: hi}); len(got) != 1 {
		t.Fatalf("AfterSeq=%d returned %d entries, want 1", hi, len(got))
	}
}

func auditConcurrent(t *testing.T, newStore Factory) {
	e := actorEnv(t, newStore)
	const workers, each = 8, 6
	var wg sync.WaitGroup
	errs := make(chan error, workers*each)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				_, err := e.m.CreateItem(e.ctx, gk.Item{Name: fmt.Sprintf("item-%d-%d", w, i), Type: gk.RoleType})
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		must(t, err)
	}
	got := auditList(t, e.ctx, e.m, gk.AuditFilter{})
	if len(got) != workers*each {
		t.Fatalf("entries = %d, want %d", len(got), workers*each)
	}
	seen := map[string]bool{}
	for i, en := range got {
		if en.Seq != uint64(i+1) {
			t.Fatalf("entry %d has seq %d; seqs must be 1..%d without gaps", i, en.Seq, len(got))
		}
		if seen[en.Item] {
			t.Fatalf("two entries for item %q", en.Item)
		}
		seen[en.Item] = true
	}
	if hi, _ := e.m.LatestAuditSeq(e.ctx); hi != uint64(workers*each) {
		t.Fatalf("LatestAuditSeq = %d, want %d", hi, workers*each)
	}
}

func auditActorAndTime(t *testing.T, newStore Factory) {
	e := newEnv(t, newStore)
	ctx, m := e.ctx, e.m

	// No actor: recorded as "" and the call still succeeds.
	_, err := m.CreateItem(ctx, gk.Item{Name: "anon", Type: gk.RoleType})
	must(t, err)
	// Different actors on the same Manager.
	_, err = m.CreateItem(gk.WithActor(ctx, "alice"), gk.Item{Name: "by-alice", Type: gk.RoleType})
	must(t, err)
	_, err = m.CreateItem(gk.WithActor(ctx, "svc:importer"), gk.Item{Name: "by-svc", Type: gk.RoleType})
	must(t, err)
	got := auditList(t, ctx, m, gk.AuditFilter{})
	if len(got) != 3 || got[0].Actor != "" || got[1].Actor != "alice" || got[2].Actor != "svc:importer" {
		t.Fatalf("actors = %+v", got)
	}
	for _, en := range got {
		if !en.At.Equal(base) {
			t.Fatalf("at = %v, want manager clock %v", en.At, base)
		}
	}

	// Straight to the store with no metadata on ctx: time falls back to now.
	start := time.Now().Add(-time.Minute)
	must(t, m.Store().CreateItem(ctx, gk.Item{Name: "direct", Type: gk.RoleType, CreatedAt: base, UpdatedAt: base}))
	got = auditList(t, ctx, m, gk.AuditFilter{Item: "direct"})
	if len(got) != 1 || got[0].Actor != "" || got[0].At.Before(start) || got[0].At.After(time.Now().Add(time.Minute)) {
		t.Fatalf("direct store entry = %+v", got)
	}
}
