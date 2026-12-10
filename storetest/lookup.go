package storetest

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"sort"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
)

// RunLookup runs the reverse-lookup conformance tests: the Store's by-item
// queries and the Manager's Subjects, Permissions and Filter.
func RunLookup(t *testing.T, newStore Factory) {
	t.Run("StoreByItem", func(t *testing.T) { runStoreByItem(t, newStore) })
	t.Run("Subjects", func(t *testing.T) { runSubjects(t, newStore) })
	t.Run("Permissions", func(t *testing.T) { runPermissions(t, newStore) })
	t.Run("Filter", func(t *testing.T) { runFilter(t, newStore) })
	t.Run("Differential", func(t *testing.T) { runLookupDifferential(t, newStore) })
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

// allSubjects returns every subject name the store mentions, sorted, plus
// one that appears nowhere.
func (e *env) allSubjects() []string {
	e.t.Helper()
	seen := map[string]bool{"nobody": true}
	as, err := e.m.Store().ListAssignments(e.ctx)
	must(e.t, err)
	for _, a := range as {
		seen[a.Subject] = true
	}
	ds, err := e.m.Store().ListDelegations(e.ctx)
	must(e.t, err)
	for _, d := range ds {
		seen[d.Delegator], seen[d.Delegate] = true, true
	}
	return sortedNames(seen)
}

func sortedNames(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// subjects runs Subjects and cross-checks it against Check for every known
// subject: a subject is listed unconditionally iff Check does not deny it
// (same effect), and a conditional entry is one Check denies.
func (e *env) subjects(item, domain string, opts gk.LookupOptions) []gk.SubjectAccess {
	e.t.Helper()
	got, err := e.m.Subjects(e.ctx, item, domain, opts)
	must(e.t, err)
	byName := map[string]gk.SubjectAccess{}
	for i, r := range got {
		if i > 0 && got[i-1].Subject >= r.Subject {
			e.t.Fatalf("Subjects(%s, %q) not sorted/unique: %v", item, domain, subjectNames(got))
		}
		byName[r.Subject] = r
	}
	for _, s := range e.allSubjects() {
		d := e.decide(s, item, domain, opts.Params)
		r, listed := byName[s]
		switch {
		case !listed && d.Effect != gk.Deny:
			e.t.Fatalf("Subjects(%s, %q) omits %s but Check says %s", item, domain, s, d.Effect)
		case listed && r.Conditional && (d.Effect != gk.Deny || !opts.IncludeConditional):
			e.t.Fatalf("Subjects(%s, %q): %s conditional but Check says %s (IncludeConditional=%v)", item, domain, s, d.Effect, opts.IncludeConditional)
		case listed && !r.Conditional && (r.Effect != d.Effect || r.Grant == nil || !reflect.DeepEqual(r.Grant, d.Grant)):
			e.t.Fatalf("Subjects(%s, %q): %s = %s/%+v, Check = %s/%+v", item, domain, s, r.Effect, r.Grant, d.Effect, d.Grant)
		case listed && r.Effect == gk.Deny:
			e.t.Fatalf("Subjects(%s, %q): %s listed with Deny", item, domain, s)
		}
	}
	return got
}

func (e *env) wantSubjects(item, domain string, opts gk.LookupOptions, want ...string) []gk.SubjectAccess {
	e.t.Helper()
	got := e.subjects(item, domain, opts)
	if names := subjectNames(got); !equalStrings(names, append([]string{}, want...)) {
		e.t.Fatalf("Subjects(%s, %q, %+v) = %v, want %v", item, domain, opts, names, want)
	}
	return got
}

func subjectNames(rs []gk.SubjectAccess) []string {
	out := []string{}
	for _, r := range rs {
		out = append(out, r.Subject)
	}
	return out
}

func itemNames(rs []gk.ItemAccess) []string {
	out := []string{}
	for _, r := range rs {
		out = append(out, r.Item)
	}
	return out
}

// permissions is subjects' counterpart for Permissions, checked against
// Check for every item.
func (e *env) permissions(subject, domain string, opts gk.LookupOptions) []gk.ItemAccess {
	e.t.Helper()
	got, err := e.m.Permissions(e.ctx, subject, domain, opts)
	must(e.t, err)
	byName := map[string]gk.ItemAccess{}
	for i, r := range got {
		if i > 0 && got[i-1].Item >= r.Item {
			e.t.Fatalf("Permissions(%s, %q) not sorted/unique: %v", subject, domain, itemNames(got))
		}
		byName[r.Item] = r
	}
	items, err := e.m.Store().ListItems(e.ctx)
	must(e.t, err)
	for _, it := range items {
		d := e.decide(subject, it.Name, domain, opts.Params)
		r, listed := byName[it.Name]
		switch {
		case !listed && d.Effect != gk.Deny:
			e.t.Fatalf("Permissions(%s, %q) omits %s but Check says %s", subject, domain, it.Name, d.Effect)
		case listed && r.Type != it.Type:
			e.t.Fatalf("Permissions(%s, %q): %s has type %s, want %s", subject, domain, it.Name, r.Type, it.Type)
		case listed && r.Conditional && (d.Effect != gk.Deny || !opts.IncludeConditional):
			e.t.Fatalf("Permissions(%s, %q): %s conditional but Check says %s (IncludeConditional=%v)", subject, domain, it.Name, d.Effect, opts.IncludeConditional)
		case listed && !r.Conditional && (r.Effect != d.Effect || r.Grant == nil || !reflect.DeepEqual(r.Grant, d.Grant)):
			e.t.Fatalf("Permissions(%s, %q): %s = %s/%+v, Check = %s/%+v", subject, domain, it.Name, r.Effect, r.Grant, d.Effect, d.Grant)
		case listed && r.Effect == gk.Deny:
			e.t.Fatalf("Permissions(%s, %q): %s listed with Deny", subject, domain, it.Name)
		}
	}
	return got
}

func (e *env) wantPermissions(subject, domain string, opts gk.LookupOptions, want ...string) []gk.ItemAccess {
	e.t.Helper()
	got := e.permissions(subject, domain, opts)
	if names := itemNames(got); !equalStrings(names, append([]string{}, want...)) {
		e.t.Fatalf("Permissions(%s, %q, %+v) = %v, want %v", subject, domain, opts, names, want)
	}
	return got
}

// ownRule registers "own", which passes when Params["owner"] is the acting
// subject. It depends on the actor, so any state shared between candidates
// that leaked one subject's answer to another would break the tests.
func (e *env) ownRule() {
	e.t.Helper()
	must(e.t, e.m.RegisterRule("own", func(_ context.Context, rc gk.RuleContext) (bool, error) {
		return rc.Params["owner"] == rc.Actor, nil
	}))
}

var withConditional = gk.LookupOptions{IncludeConditional: true}

func runSubjects(t *testing.T, newStore Factory) {
	none := gk.LookupOptions{}

	t.Run("DirectAndHierarchySorted", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		// Insertion order is deliberately not alphabetical.
		e.assign(gk.Assignment{Subject: "zed", Item: "posts:read"})
		e.assign(gk.Assignment{Subject: "carol", Item: "admin"})
		e.assign(gk.Assignment{Subject: "alice", Item: "editor"})
		e.assign(gk.Assignment{Subject: "bob", Item: "posts:update"})
		e.wantSubjects("posts:update", "", none, "alice", "bob", "carol")
		got := e.wantSubjects("posts:read", "", none, "alice", "bob", "carol", "zed")
		if g := got[0].Grant; g.Assignment == nil || g.Assignment.Item != "editor" ||
			!equalStrings(g.Path, []string{"editor", "posts:update", "posts:read"}) {
			t.Fatalf("alice's grant on posts:read = %+v", g)
		}
		if got[0].Effect != gk.Allow || got[0].Conditional {
			t.Fatalf("alice = %+v", got[0])
		}
		e.wantSubjects("users:manage", "", none, "carol")
		e.wantSubjects("editor", "", none, "alice", "carol")
		e.wantSubjects("admin", "", none, "carol")
	})

	t.Run("Domains", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "dave", Item: "editor", Domain: "acme"})
		e.assign(gk.Assignment{Subject: "erin", Item: "editor"})
		e.assign(gk.Assignment{Subject: "fay", Item: "editor", Domain: "globex"})
		e.wantSubjects("posts:update", "acme", none, "dave", "erin")
		e.wantSubjects("posts:update", "globex", none, "erin", "fay")
		e.wantSubjects("posts:update", "", none, "erin")
		e.wantSubjects("posts:update", "elsewhere", none, "erin")
	})

	t.Run("WindowsExcludeExpiredAndFuture", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "gus", Item: "editor", Window: gk.Window{NotAfter: base.Add(10 * time.Minute)}})
		e.assign(gk.Assignment{Subject: "hal", Item: "editor", Window: gk.Window{NotBefore: base.Add(10 * time.Minute)}})
		e.assign(gk.Assignment{Subject: "ivy", Item: "editor"})
		e.wantSubjects("posts:read", "", none, "gus", "ivy")
		e.clock.Advance(10 * time.Minute) // NotAfter is exclusive, NotBefore inclusive
		e.wantSubjects("posts:read", "", none, "hal", "ivy")
		e.clock.Advance(time.Hour)
		e.wantSubjects("posts:read", "", none, "hal", "ivy")
	})

	t.Run("DelegationAndRedelegationChain", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		root := e.assign(gk.Assignment{Subject: "alice", Item: "admin", Domain: "acme", Delegable: true})
		del := func(from, to, item string, redel bool, w gk.Window) gk.Delegation {
			d, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: from, Delegate: to, Item: item, Domain: "acme", Redelegable: redel, Window: w})
			must(t, err)
			return d
		}
		del("alice", "bob", "editor", true, gk.Window{})
		del("bob", "carol", "posts:update", true, gk.Window{})
		del("carol", "dina", "posts:update", false, gk.Window{})
		short := del("alice", "dan", "editor", false, gk.Window{NotAfter: base.Add(5 * time.Minute)})
		_ = short
		// A fourth hop exceeds the default depth of 3.
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "dina", Delegate: "eve", Item: "posts:update", Domain: "acme"})
		wantErr(t, err, gk.ErrNotDelegable)

		got := e.wantSubjects("posts:read", "acme", none, "alice", "bob", "carol", "dan", "dina")
		dina := got[4]
		if dina.Grant.Delegation == nil || dina.Grant.Delegation.Delegator != "carol" ||
			dina.Grant.Via.Via.Via == nil || dina.Grant.Root().Assignment.ID != root.ID {
			t.Fatalf("dina's chain = %+v", dina.Grant)
		}
		// Delegations cover only the delegated subtree and domain.
		e.wantSubjects("users:manage", "acme", none, "alice")
		e.wantSubjects("posts:read", "globex", none)
		e.wantSubjects("editor", "acme", none, "alice", "bob", "dan")

		e.clock.Advance(6 * time.Minute) // dan's delegation lapses
		e.wantSubjects("posts:read", "acme", none, "alice", "bob", "carol", "dina")

		// Revoking the delegator's own grant silences the whole chain.
		must(t, e.m.Revoke(e.ctx, root.ID))
		e.wantSubjects("posts:read", "acme", none)
		e.wantSubjects("editor", "acme", none)
	})

	t.Run("DelegationDisabled", func(t *testing.T) {
		e := newEnv(t, newStore, gk.WithMaxDelegationDepth(0))
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "admin", Delegable: true})
		// Delegation rows can still exist (written before it was disabled).
		must(t, e.m.Store().CreateDelegation(e.ctx, gk.Delegation{ID: "d", Delegator: "alice", Delegate: "bob", Item: "editor", CreatedAt: base}))
		e.wantSubjects("posts:read", "", none, "alice")
	})

	t.Run("RulesConditionalMarker", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.ownRule()
		_, err := e.m.CreateItem(e.ctx, gk.Item{Name: "posts:own", Type: gk.PermissionType, Rule: "own"})
		must(t, err)
		e.child("editor", "posts:own")
		e.assign(gk.Assignment{Subject: "frank", Item: "posts:update", Rule: "own"})
		e.assign(gk.Assignment{Subject: "gwen", Item: "posts:update", Rule: "own"})
		e.assign(gk.Assignment{Subject: "grace", Item: "editor"})
		owner := func(who string) gk.LookupOptions { return gk.LookupOptions{Params: map[string]any{"owner": who}} }

		// The rule sees each candidate as the actor: only the owner passes.
		e.wantSubjects("posts:update", "", owner("frank"), "frank", "grace")
		e.wantSubjects("posts:update", "", owner("gwen"), "grace", "gwen")
		// Without a matching owner the rule-gated paths are excluded...
		e.wantSubjects("posts:update", "", owner("nobody"), "grace")
		e.wantSubjects("posts:update", "", none, "grace")
		// ...unless conditionals are requested, which marks them.
		got := e.wantSubjects("posts:update", "", gk.LookupOptions{IncludeConditional: true}, "frank", "grace", "gwen")
		if !got[0].Conditional || got[1].Conditional || !got[2].Conditional {
			t.Fatalf("conditional flags = %v %v %v, want true false true", got[0].Conditional, got[1].Conditional, got[2].Conditional)
		}
		if got[0].Effect != gk.Allow || got[0].Grant == nil || got[0].Grant.Assignment.Rule != "own" {
			t.Fatalf("conditional entry = %+v", got[0])
		}
		// A matching owner makes the entry unconditional again.
		withOwner := gk.LookupOptions{Params: map[string]any{"owner": "frank"}, IncludeConditional: true}
		got = e.wantSubjects("posts:update", "", withOwner, "frank", "grace", "gwen")
		if got[0].Conditional || got[1].Conditional || !got[2].Conditional {
			t.Fatalf("conditional flags with owner = %v %v %v", got[0].Conditional, got[1].Conditional, got[2].Conditional)
		}

		// A rule on the item itself guards every path through it.
		e.wantSubjects("posts:own", "", owner("grace"), "grace")
		e.wantSubjects("posts:own", "", owner("frank"))
		got = e.wantSubjects("posts:own", "", withConditional, "grace")
		if !got[0].Conditional {
			t.Fatal("item-rule-gated subject must be conditional without params")
		}
	})

	t.Run("RuleErrorFailsClosed", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		boom := errors.New("boom")
		must(t, e.m.RegisterRule("boom", func(context.Context, gk.RuleContext) (bool, error) { return false, boom }))
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Rule: "boom"})
		got, err := e.m.Subjects(e.ctx, "posts:read", "", none)
		if !errors.Is(err, boom) || got != nil {
			t.Fatalf("Subjects = %v, %v; want nil and the rule error", got, err)
		}
		_, err = e.m.Permissions(e.ctx, "alice", "", none)
		if !errors.Is(err, boom) {
			t.Fatalf("Permissions error = %v, want the rule error", err)
		}
	})

	t.Run("NeedsApprovalReported", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		got := e.wantSubjects("wire:send", "acme", none, "alice")
		if got[0].Effect != gk.NeedsApproval || got[0].Grant == nil {
			t.Fatalf("alice = %+v, want NeedsApproval with a grant", got[0])
		}
		e.wantSubjects("wire:send", "", none)
		got = e.wantSubjects("wire:approve", "acme", none, "boss1", "boss2", "boss3")
		if got[0].Effect != gk.Allow {
			t.Fatalf("boss1 = %+v", got[0])
		}
	})

	t.Run("CandidatePrefilterBoundsWork", func(t *testing.T) {
		cs := &countingStore{Store: newStore(t)}
		c := NewClock(base)
		e := &env{t: t, ctx: context.Background(), m: gk.New(cs, gk.WithClock(c.Now)), clock: c}
		e.blog()
		for i := 0; i < 20; i++ {
			e.assign(gk.Assignment{Subject: fmt.Sprint("old", i), Item: "editor", Window: gk.Window{NotAfter: base.Add(-time.Hour)}})
			e.assign(gk.Assignment{Subject: fmt.Sprint("other", i), Item: "editor", Domain: "elsewhere"})
			must(t, cs.CreateDelegation(e.ctx, gk.Delegation{ID: fmt.Sprint("d", i), Delegator: "alice", Delegate: fmt.Sprint("deleg", i),
				Item: "editor", Domain: "elsewhere", CreatedAt: base}))
		}
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Domain: "acme"})
		*cs = countingStore{Store: cs.Store}
		got, err := e.m.Subjects(e.ctx, "posts:read", "acme", none)
		must(t, err)
		if names := subjectNames(got); !equalStrings(names, []string{"alice"}) {
			t.Fatalf("Subjects = %v", names)
		}
		if cs.subjectReads != 1 {
			t.Fatalf("evaluated %d candidates, want only the 1 active in-domain subject", cs.subjectReads)
		}
	})

	t.Run("Errors", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		_, err := e.m.Subjects(e.ctx, "missing", "", none)
		wantErr(t, err, gk.ErrNotFound)
		_, err = e.m.Subjects(e.ctx, "", "", none)
		wantErr(t, err, gk.ErrInvalid)
		_, err = e.m.Subjects(e.ctx, "editor", " acme", none)
		wantErr(t, err, gk.ErrInvalid)
		ctx, cancel := context.WithCancel(e.ctx)
		cancel()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor"})
		if _, err := e.m.Subjects(ctx, "posts:read", "", none); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled Subjects error = %v", err)
		}
	})
}

func runPermissions(t *testing.T, newStore Factory) {
	none := gk.LookupOptions{}

	t.Run("HierarchyTypesSorted", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor"})
		e.assign(gk.Assignment{Subject: "carol", Item: "admin"})
		got := e.wantPermissions("alice", "", none, "editor", "posts:read", "posts:update")
		if got[0].Type != gk.RoleType || got[1].Type != gk.PermissionType {
			t.Fatalf("types = %v %v", got[0].Type, got[1].Type)
		}
		if !equalStrings(got[1].Grant.Path, []string{"editor", "posts:update", "posts:read"}) {
			t.Fatalf("posts:read path = %v", got[1].Grant.Path)
		}
		e.wantPermissions("carol", "", none, "admin", "editor", "posts:read", "posts:update", "users:manage")
		e.wantPermissions("nobody", "", none)
		_, err := e.m.Permissions(e.ctx, "", "", none)
		wantErr(t, err, gk.ErrInvalid)
	})

	t.Run("DiamondListsOnce", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.role("top", "left", "right")
		e.perm("leaf")
		e.child("top", "left", "right")
		e.child("left", "leaf")
		e.child("right", "leaf")
		e.assign(gk.Assignment{Subject: "alice", Item: "top"})
		e.wantPermissions("alice", "", none, "leaf", "left", "right", "top")
	})

	t.Run("DomainsAndWindows", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "dave", Item: "editor", Domain: "acme"})
		e.assign(gk.Assignment{Subject: "dave", Item: "users:manage"}) // global
		e.assign(gk.Assignment{Subject: "dave", Item: "admin", Domain: "late", Window: gk.Window{NotBefore: base.Add(time.Hour)}})
		e.assign(gk.Assignment{Subject: "dave", Item: "admin", Domain: "old", Window: gk.Window{NotAfter: base.Add(time.Hour)}})
		e.wantPermissions("dave", "acme", none, "editor", "posts:read", "posts:update", "users:manage")
		e.wantPermissions("dave", "globex", none, "users:manage")
		e.wantPermissions("dave", "", none, "users:manage")
		e.wantPermissions("dave", "late", none, "users:manage")
		e.wantPermissions("dave", "old", none, "admin", "editor", "posts:read", "posts:update", "users:manage")
		e.clock.Advance(2 * time.Hour)
		e.wantPermissions("dave", "late", none, "admin", "editor", "posts:read", "posts:update", "users:manage")
		e.wantPermissions("dave", "old", none, "users:manage")
	})

	t.Run("DelegationSubsetAndRevocation", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		root := e.assign(gk.Assignment{Subject: "alice", Item: "admin", Delegable: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "posts:update", Redelegable: true})
		must(t, err)
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "bob", Delegate: "carol", Item: "posts:read"})
		must(t, err)
		got := e.wantPermissions("bob", "", none, "posts:read", "posts:update")
		if got[0].Grant.Delegation == nil || got[0].Grant.Root().Assignment.ID != root.ID {
			t.Fatalf("bob's grant = %+v", got[0].Grant)
		}
		e.wantPermissions("carol", "", none, "posts:read")
		must(t, e.m.Revoke(e.ctx, root.ID))
		e.wantPermissions("bob", "", none)
		e.wantPermissions("carol", "", none)
	})

	t.Run("RulesConditionalMarker", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.ownRule()
		e.assign(gk.Assignment{Subject: "frank", Item: "editor", Rule: "own"})
		e.assign(gk.Assignment{Subject: "frank", Item: "users:manage"})
		e.wantPermissions("frank", "", none, "users:manage")
		got := e.wantPermissions("frank", "", withConditional, "editor", "posts:read", "posts:update", "users:manage")
		for _, r := range got {
			if want := r.Item != "users:manage"; r.Conditional != want {
				t.Fatalf("%s conditional = %v, want %v", r.Item, r.Conditional, want)
			}
		}
		owned := gk.LookupOptions{Params: map[string]any{"owner": "frank"}, IncludeConditional: true}
		for _, r := range e.wantPermissions("frank", "", owned, "editor", "posts:read", "posts:update", "users:manage") {
			if r.Conditional {
				t.Fatalf("%s still conditional when the rule passes", r.Item)
			}
		}
		e.wantPermissions("frank", "", gk.LookupOptions{Params: map[string]any{"owner": "frank"}}, "editor", "posts:read", "posts:update", "users:manage")
		e.wantPermissions("frank", "", gk.LookupOptions{Params: map[string]any{"owner": "x"}}, "users:manage")
	})

	t.Run("NeedsApprovalReported", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		got := e.wantPermissions("alice", "acme", none, "wire:send")
		if got[0].Effect != gk.NeedsApproval {
			t.Fatalf("wire:send effect = %s", got[0].Effect)
		}
		e.wantPermissions("alice", "", none)
	})
}

// countingStore counts the reads that dominate evaluation cost.
type countingStore struct {
	gk.Store
	subjectReads, delegationReads, parentReads int
}

func (c *countingStore) AssignmentsBySubject(ctx context.Context, s string) ([]gk.Assignment, error) {
	c.subjectReads++
	return c.Store.AssignmentsBySubject(ctx, s)
}

func (c *countingStore) DelegationsTo(ctx context.Context, s string) ([]gk.Delegation, error) {
	c.delegationReads++
	return c.Store.DelegationsTo(ctx, s)
}

func (c *countingStore) Parents(ctx context.Context, n string) ([]string, error) {
	c.parentReads++
	return c.Store.Parents(ctx, n)
}

func runFilter(t *testing.T, newStore Factory) {
	owner := func(who string) map[string]any { return map[string]any{"owner": who} }

	t.Run("MixedCandidates", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.ownRule()
		e.assign(gk.Assignment{Subject: "frank", Item: "posts:update", Rule: "own"})
		e.assign(gk.Assignment{Subject: "grace", Item: "editor"})
		posts := []map[string]any{owner("frank"), owner("bob"), nil, owner("frank"), {}}
		for subject, want := range map[string][]bool{
			"frank":  {true, false, false, true, false},
			"grace":  {true, true, true, true, true},
			"nobody": {false, false, false, false, false},
		} {
			req := gk.Request{Subject: subject, Item: "posts:update"}
			got, err := e.m.Filter(e.ctx, req, posts)
			must(t, err)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("Filter(%s) = %v, want %v", subject, got, want)
			}
			for i, p := range posts { // never disagree with Check
				req.Params = p
				if d := e.decide(subject, "posts:update", "", p); d.Allowed() != got[i] {
					t.Fatalf("Filter(%s)[%d] = %v but Check = %s", subject, i, got[i], d.Effect)
				}
			}
		}
	})

	t.Run("NeedsApprovalIsNotAllowed", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		got, err := e.m.Filter(e.ctx, gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}, []map[string]any{nil, owner("x")})
		must(t, err)
		if !reflect.DeepEqual(got, []bool{false, false}) {
			t.Fatalf("Filter = %v, want all false for an approval-protected item", got)
		}
	})

	t.Run("EdgeCases", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "grace", Item: "editor"})
		req := gk.Request{Subject: "grace", Item: "posts:read"}
		got, err := e.m.Filter(e.ctx, req, nil)
		if err != nil || got == nil || len(got) != 0 {
			t.Fatalf("Filter(nil candidates) = %v, %v; want empty non-nil", got, err)
		}
		_, err = e.m.Filter(e.ctx, gk.Request{Subject: "grace", Item: "missing"}, nil)
		wantErr(t, err, gk.ErrNotFound)
		_, err = e.m.Filter(e.ctx, gk.Request{Subject: "", Item: "posts:read"}, nil)
		wantErr(t, err, gk.ErrInvalid)
		req.Params = owner("grace")
		_, err = e.m.Filter(e.ctx, req, []map[string]any{nil})
		wantErr(t, err, gk.ErrInvalid)
		req.Params = nil
		ctx, cancel := context.WithCancel(e.ctx)
		cancel()
		if _, err := e.m.Filter(ctx, req, []map[string]any{nil}); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled Filter error = %v", err)
		}
		boom := errors.New("boom")
		must(t, e.m.RegisterRule("boom", func(_ context.Context, rc gk.RuleContext) (bool, error) {
			if rc.Params["bad"] == true {
				return false, boom
			}
			return true, nil
		}))
		e.assign(gk.Assignment{Subject: "hank", Item: "editor", Rule: "boom"})
		got, err = e.m.Filter(e.ctx, gk.Request{Subject: "hank", Item: "posts:read"}, []map[string]any{nil, {"bad": true}})
		if !errors.Is(err, boom) || got != nil {
			t.Fatalf("Filter = %v, %v; want nil and the rule error", got, err)
		}
	})

	t.Run("SharesStoreReads", func(t *testing.T) {
		const n = 50
		cs := &countingStore{Store: newStore(t)}
		c := NewClock(base)
		e := &env{t: t, ctx: context.Background(), m: gk.New(cs, gk.WithClock(c.Now)), clock: c}
		e.blog()
		e.ownRule()
		e.assign(gk.Assignment{Subject: "frank", Item: "editor", Rule: "own"})
		posts := make([]map[string]any, n)
		for i := range posts {
			posts[i] = owner(fmt.Sprint("p", i%3))
		}
		posts[7] = owner("frank")
		*cs = countingStore{Store: cs.Store}
		got, err := e.m.Filter(e.ctx, gk.Request{Subject: "frank", Item: "posts:update"}, posts)
		must(t, err)
		for i, ok := range got {
			if ok != (i == 7) {
				t.Fatalf("Filter[%d] = %v", i, ok)
			}
		}
		if cs.subjectReads != 1 || cs.delegationReads > 1 || cs.parentReads > 3 {
			t.Fatalf("%d candidates cost %d assignment, %d delegation, %d parent reads; want one shared read each", n, cs.subjectReads, cs.delegationReads, cs.parentReads)
		}
	})
}

// runLookupDifferential compares Subjects, Permissions and Filter with
// brute-force Check over random graphs that mix hierarchy, domains, time
// windows, rules (one actor-dependent), approval-protected items and
// delegations written straight to the store (so chains the Manager would
// refuse, such as ones deeper than the limit, are covered).
func runLookupDifferential(t *testing.T, newStore Factory) {
	const trials, nItems, nSubjects = 3, 10, 5
	ctx := context.Background()
	domains := []string{"", "a", "b"}
	windows := []gk.Window{{}, {}, {NotAfter: ts(-5)}, {NotBefore: ts(5)}, {NotBefore: ts(-5), NotAfter: ts(5)}}
	params := []map[string]any{nil, {"ok": true}, {"ok": false}}
	subj := func(i int) string { return fmt.Sprint("s", i) }
	item := func(i int) string { return fmt.Sprintf("i%02d", i) }

	// Guard against a vacuous comparison: the random graphs must produce
	// every kind of result.
	var sawAllow, sawNeeds, sawCond, sawDelegated int
	for trial := 0; trial < trials; trial++ {
		rng := rand.New(rand.NewPCG(uint64(trial), 99))
		st := newStore(t)
		depth := 1 + rng.IntN(3)
		clock := NewClock(base)
		m := gk.New(st, gk.WithClock(clock.Now), gk.WithMaxDelegationDepth(depth))
		// ref has the same data but every rule passes: it computes what
		// Check would say if all rules held, i.e. the conditional set.
		ref := gk.New(st, gk.WithClock(clock.Now), gk.WithMaxDelegationDepth(depth))
		gate := func(_ context.Context, rc gk.RuleContext) (bool, error) { return rc.Params["ok"] == true, nil }
		notS0 := func(_ context.Context, rc gk.RuleContext) (bool, error) { return rc.Actor != "s0", nil }
		yes := func(context.Context, gk.RuleContext) (bool, error) { return true, nil }
		for name, fn := range map[string]gk.RuleFunc{"gate": gate, "notS0": notS0} {
			must(t, m.RegisterRule(name, fn))
			must(t, ref.RegisterRule(name, yes))
		}
		rules := []string{"", "", "", "gate", "notS0"}

		must(t, mustItem(m, ctx, gk.Item{Name: "appr", Type: gk.PermissionType}))
		for i := 0; i < nItems; i++ {
			it := gk.Item{Name: item(i), Type: gk.RoleType, Rule: rules[rng.IntN(len(rules))]}
			if i >= nItems/3 {
				it.Type = gk.PermissionType
				if rng.IntN(5) == 0 {
					it.Approval = &gk.ApprovalPolicy{Required: 1, ApproverPermission: "appr", TTL: time.Hour}
				}
			}
			if rng.IntN(2) == 0 {
				it.Rule = ""
			}
			must(t, mustItem(m, ctx, it))
		}
		for i := 0; i < nItems; i++ {
			for j := i + 1; j < nItems; j++ {
				if rng.IntN(4) != 0 {
					continue
				}
				if err := m.AddChild(ctx, item(i), item(j)); err != nil && !errors.Is(err, gk.ErrInvalid) {
					t.Fatal(err)
				}
			}
		}
		id := 0
		for k := 0; k < 3*nSubjects; k++ {
			id++
			must(t, st.CreateAssignment(ctx, gk.Assignment{
				ID: fmt.Sprint("a", id), Subject: subj(rng.IntN(nSubjects)), Item: item(rng.IntN(nItems)),
				Domain: domains[rng.IntN(len(domains))], Window: windows[rng.IntN(len(windows))],
				Rule: rules[rng.IntN(len(rules))], Delegable: rng.IntN(2) == 0, CreatedAt: ts(-10),
			}))
		}
		for k := 0; k < 2*nSubjects; k++ {
			from, to := rng.IntN(nSubjects), rng.IntN(nSubjects)
			if from == to {
				continue
			}
			id++
			must(t, st.CreateDelegation(ctx, gk.Delegation{
				ID: fmt.Sprint("d", id), Delegator: subj(from), Delegate: subj(to), Item: item(rng.IntN(nItems)),
				Domain: domains[rng.IntN(len(domains))], Window: windows[rng.IntN(len(windows))],
				Redelegable: rng.IntN(2) == 0, CreatedAt: ts(-10),
			}))
		}

		memo := map[string]gk.Decision{}
		check := func(mgr *gk.Manager, s, it, d string, p map[string]any) gk.Decision {
			t.Helper()
			key := fmt.Sprint(mgr == ref, "|", s, "|", it, "|", d, "|", p)
			if dec, ok := memo[key]; ok {
				return dec
			}
			dec, err := mgr.Check(ctx, gk.Request{Subject: s, Item: it, Domain: d, Params: p})
			must(t, err)
			memo[key] = dec
			return dec
		}
		subjects := []string{"ghost"}
		for i := 0; i < nSubjects; i++ {
			subjects = append(subjects, subj(i))
		}
		for _, d := range []string{"", "a"} {
			for _, p := range params[:2] {
				for i := 0; i < nItems; i++ {
					for _, cond := range []bool{false, true} {
						got, err := m.Subjects(ctx, item(i), d, gk.LookupOptions{Params: p, IncludeConditional: cond})
						must(t, err)
						type row struct {
							effect gk.Effect
							cond   bool
						}
						gotRows := map[string]row{}
						for _, r := range got {
							gotRows[r.Subject] = row{r.Effect, r.Conditional}
							switch {
							case r.Conditional:
								sawCond++
							case r.Effect == gk.NeedsApproval:
								sawNeeds++
							default:
								sawAllow++
							}
							if r.Grant != nil && r.Grant.Delegation != nil {
								sawDelegated++
							}
							if r.Grant == nil {
								t.Fatalf("trial %d: %s has no grant", trial, r.Subject)
							}
						}
						wantRows := map[string]row{}
						for _, s := range subjects {
							if dec := check(m, s, item(i), d, p); dec.Effect != gk.Deny {
								wantRows[s] = row{dec.Effect, false}
							} else if cond {
								if rd := check(ref, s, item(i), d, p); rd.Effect != gk.Deny {
									wantRows[s] = row{rd.Effect, true}
								}
							}
						}
						if !reflect.DeepEqual(gotRows, wantRows) {
							t.Fatalf("trial %d depth %d Subjects(%s, %q, params=%v, cond=%v):\n got  %v\n want %v",
								trial, depth, item(i), d, p, cond, gotRows, wantRows)
						}
					}
				}
				for _, s := range subjects {
					for _, cond := range []bool{false, true} {
						got, err := m.Permissions(ctx, s, d, gk.LookupOptions{Params: p, IncludeConditional: cond})
						must(t, err)
						var gotNames, wantNames []string
						for _, r := range got {
							gotNames = append(gotNames, fmt.Sprintf("%s/%s/%v", r.Item, r.Effect, r.Conditional))
						}
						for i := 0; i < nItems; i++ {
							if dec := check(m, s, item(i), d, p); dec.Effect != gk.Deny {
								wantNames = append(wantNames, fmt.Sprintf("%s/%s/false", item(i), dec.Effect))
							} else if cond {
								if rd := check(ref, s, item(i), d, p); rd.Effect != gk.Deny {
									wantNames = append(wantNames, fmt.Sprintf("%s/%s/true", item(i), rd.Effect))
								}
							}
						}
						if !equalStrings(gotNames, wantNames) {
							t.Fatalf("trial %d depth %d Permissions(%s, %q, params=%v, cond=%v):\n got  %v\n want %v",
								trial, depth, s, d, p, cond, gotNames, wantNames)
						}
					}
					for i := 0; i < nItems; i += 3 {
						got, err := m.Filter(ctx, gk.Request{Subject: s, Item: item(i), Domain: d}, params)
						must(t, err)
						for k, p := range params {
							if want := check(m, s, item(i), d, p).Allowed(); got[k] != want {
								t.Fatalf("trial %d Filter(%s, %s, %q)[%d] = %v, Check = %v", trial, s, item(i), d, k, got[k], want)
							}
						}
					}
				}
			}
		}
	}
	if sawAllow == 0 || sawNeeds == 0 || sawCond == 0 || sawDelegated == 0 {
		t.Fatalf("random graphs were too sparse: allow=%d needs-approval=%d conditional=%d delegated=%d", sawAllow, sawNeeds, sawCond, sawDelegated)
	}
	t.Logf("compared allow=%d needs-approval=%d conditional=%d delegated=%d subject rows with Check", sawAllow, sawNeeds, sawCond, sawDelegated)
}

func mustItem(m *gk.Manager, ctx context.Context, it gk.Item) error {
	_, err := m.CreateItem(ctx, it)
	return err
}
