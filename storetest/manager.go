package storetest

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
)

// Clock is a settable time source for Manager tests.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

func NewClock(t time.Time) *Clock { return &Clock{t: t} }

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *Clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func (c *Clock) Advance(d time.Duration) { c.Set(c.Now().Add(d)) }

type env struct {
	t     *testing.T
	ctx   context.Context
	m     *gk.Manager
	clock *Clock
}

func newEnv(t *testing.T, newStore Factory, opts ...gk.Option) *env {
	c := NewClock(base)
	opts = append([]gk.Option{gk.WithClock(c.Now)}, opts...)
	return &env{t: t, ctx: context.Background(), m: gk.New(newStore(t), opts...), clock: c}
}

func (e *env) role(names ...string) {
	e.t.Helper()
	for _, n := range names {
		_, err := e.m.CreateItem(e.ctx, gk.Item{Name: n, Type: gk.RoleType})
		must(e.t, err)
	}
}

func (e *env) perm(names ...string) {
	e.t.Helper()
	for _, n := range names {
		_, err := e.m.CreateItem(e.ctx, gk.Item{Name: n, Type: gk.PermissionType})
		must(e.t, err)
	}
}

func (e *env) child(parent string, children ...string) {
	e.t.Helper()
	for _, c := range children {
		must(e.t, e.m.AddChild(e.ctx, parent, c))
	}
}

func (e *env) assign(a gk.Assignment) gk.Assignment {
	e.t.Helper()
	out, err := e.m.Assign(e.ctx, a)
	must(e.t, err)
	return out
}

func (e *env) decide(subject, item, domain string, params map[string]any) gk.Decision {
	e.t.Helper()
	d, err := e.m.Check(e.ctx, gk.Request{Subject: subject, Item: item, Domain: domain, Params: params})
	must(e.t, err)
	return d
}

func (e *env) expect(want gk.Effect, subject, item, domain string) gk.Decision {
	e.t.Helper()
	d := e.decide(subject, item, domain, nil)
	if d.Effect != want {
		e.t.Fatalf("Check(%s, %s, %q) = %s, want %s", subject, item, domain, d.Effect, want)
	}
	if (d.Effect == gk.Deny) != (d.Grant == nil) {
		e.t.Fatalf("Check(%s, %s, %q): effect %s with grant %+v", subject, item, domain, d.Effect, d.Grant)
	}
	return d
}

// blog builds: admin > editor > {posts:update > posts:read}, admin > users:manage.
func (e *env) blog() {
	e.t.Helper()
	e.role("admin", "editor")
	e.perm("posts:update", "posts:read", "users:manage")
	e.child("admin", "editor", "users:manage")
	e.child("editor", "posts:update")
	e.child("posts:update", "posts:read")
}

// RunManager runs end-to-end Manager scenarios against the backend.
func RunManager(t *testing.T, newStore Factory) {
	t.Run("ItemValidation", func(t *testing.T) {
		e := newEnv(t, newStore)
		ctx := e.ctx
		_, err := e.m.CreateItem(ctx, gk.Item{Name: "x", Type: 0})
		wantErr(t, err, gk.ErrInvalid)
		_, err = e.m.CreateItem(ctx, gk.Item{Name: " x", Type: gk.RoleType})
		wantErr(t, err, gk.ErrInvalid)
		_, err = e.m.CreateItem(ctx, gk.Item{Name: "r", Type: gk.RoleType,
			Approval: &gk.ApprovalPolicy{Required: 1, ApproverPermission: "a", TTL: time.Hour}})
		wantErr(t, err, gk.ErrInvalid)
		_, err = e.m.CreateItem(ctx, gk.Item{Name: "p", Type: gk.PermissionType,
			Approval: &gk.ApprovalPolicy{Required: 0, ApproverPermission: "a", TTL: time.Hour}})
		wantErr(t, err, gk.ErrInvalid)

		it, err := e.m.CreateItem(ctx, gk.Item{Name: "editor", Type: gk.RoleType})
		must(t, err)
		if !it.CreatedAt.Equal(base) {
			t.Fatalf("CreatedAt = %v, want clock time %v", it.CreatedAt, base)
		}
		_, err = e.m.CreateItem(ctx, gk.Item{Name: "editor", Type: gk.RoleType})
		wantErr(t, err, gk.ErrExists)

		e.clock.Advance(time.Minute)
		_, err = e.m.UpdateItem(ctx, gk.Item{Name: "editor", Type: gk.PermissionType})
		wantErr(t, err, gk.ErrInvalid)
		up, err := e.m.UpdateItem(ctx, gk.Item{Name: "editor", Type: gk.RoleType, Description: "edits"})
		must(t, err)
		if !up.CreatedAt.Equal(base) || !up.UpdatedAt.Equal(ts(1)) || up.Description != "edits" {
			t.Fatalf("UpdateItem = %+v", up)
		}

		e.perm("posts:read")
		wantErr(t, e.m.AddChild(ctx, "posts:read", "editor"), gk.ErrInvalid)
		wantErr(t, e.m.AddChild(ctx, "editor", "nope"), gk.ErrNotFound)
	})

	t.Run("AssignValidation", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.role("admin")
		for _, a := range []gk.Assignment{
			{Subject: "", Item: "admin"},
			{Subject: "alice", Item: ""},
			{Subject: "alice", Item: "admin", Domain: " acme"},
			{Subject: "alice", Item: "admin", Window: gk.Window{NotBefore: ts(5), NotAfter: ts(5)}},
		} {
			_, err := e.m.Assign(e.ctx, a)
			wantErr(t, err, gk.ErrInvalid)
		}
		_, err := e.m.Assign(e.ctx, gk.Assignment{Subject: "alice", Item: "nope"})
		wantErr(t, err, gk.ErrNotFound)
		a := e.assign(gk.Assignment{Subject: "alice", Item: "admin"})
		if len(a.ID) != 32 || !a.CreatedAt.Equal(base) {
			t.Fatalf("Assign = %+v", a)
		}
		fixed := e.assign(gk.Assignment{ID: "import-1", Subject: "bob", Item: "admin"})
		if fixed.ID != "import-1" {
			t.Fatalf("supplied ID not kept: %q", fixed.ID)
		}
		_, err = e.m.Assign(e.ctx, gk.Assignment{ID: "import-1", Subject: "bob", Item: "admin"})
		wantErr(t, err, gk.ErrExists)
	})

	t.Run("CheckValidation", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		_, err := e.m.Check(e.ctx, gk.Request{Subject: "", Item: "posts:read"})
		wantErr(t, err, gk.ErrInvalid)
		d, err := e.m.Check(e.ctx, gk.Request{Subject: "alice", Item: "posts:raed"})
		wantErr(t, err, gk.ErrNotFound)
		if d.Effect != gk.Deny {
			t.Fatal("error must come with Deny")
		}
	})

	t.Run("Hierarchy", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		asg := e.assign(gk.Assignment{Subject: "alice", Item: "editor"})
		e.assign(gk.Assignment{Subject: "root", Item: "admin"})

		d := e.expect(gk.Allow, "alice", "posts:read", "")
		if !reflect.DeepEqual(d.Grant.Path, []string{"editor", "posts:update", "posts:read"}) {
			t.Fatalf("grant path = %v", d.Grant.Path)
		}
		if d.Grant.Holder != "alice" || d.Grant.Assignment == nil || d.Grant.Assignment.ID != asg.ID || d.Grant.Root() != d.Grant {
			t.Fatalf("grant = %+v", d.Grant)
		}
		e.expect(gk.Allow, "alice", "editor", "")
		e.expect(gk.Deny, "alice", "users:manage", "")
		e.expect(gk.Deny, "alice", "admin", "")
		e.expect(gk.Allow, "root", "posts:read", "")
		e.expect(gk.Allow, "root", "users:manage", "")
		e.expect(gk.Deny, "mallory", "posts:read", "")

		must(t, e.m.RemoveChild(e.ctx, "editor", "posts:update"))
		e.expect(gk.Deny, "alice", "posts:read", "")
		e.expect(gk.Deny, "root", "posts:read", "")
	})

	t.Run("Domains", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "admin", Domain: "acme"})
		e.assign(gk.Assignment{Subject: "ops", Item: "posts:read", Domain: gk.GlobalDomain})

		e.expect(gk.Allow, "alice", "users:manage", "acme")
		e.expect(gk.Deny, "alice", "users:manage", "globex")
		e.expect(gk.Deny, "alice", "users:manage", gk.GlobalDomain)
		e.expect(gk.Allow, "ops", "posts:read", "acme")
		e.expect(gk.Allow, "ops", "posts:read", "globex")
		e.expect(gk.Allow, "ops", "posts:read", gk.GlobalDomain)
	})

	t.Run("TimedAssignments", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "contractor", Item: "editor",
			Window: gk.Window{NotBefore: ts(10), NotAfter: ts(20)}})

		e.expect(gk.Deny, "contractor", "posts:update", "")
		e.clock.Set(ts(10))
		e.expect(gk.Allow, "contractor", "posts:update", "")
		e.clock.Set(ts(20).Add(-time.Nanosecond))
		e.expect(gk.Allow, "contractor", "posts:update", "")
		e.clock.Set(ts(20))
		e.expect(gk.Deny, "contractor", "posts:update", "")
	})

	t.Run("PicksValidAmongSeveralAssignments", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Window: gk.Window{NotAfter: ts(0)}})
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Domain: "other"})
		live := e.assign(gk.Assignment{Subject: "alice", Item: "editor", Domain: "acme"})
		d := e.expect(gk.Allow, "alice", "posts:read", "acme")
		if d.Grant.Assignment.ID != live.ID {
			t.Fatalf("granted via %s, want %s", d.Grant.Assignment.ID, live.ID)
		}
	})

	t.Run("RevokeAndRemoveItem", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		a := e.assign(gk.Assignment{Subject: "alice", Item: "editor"})
		e.assign(gk.Assignment{Subject: "bob", Item: "admin"})
		e.expect(gk.Allow, "alice", "posts:read", "")
		must(t, e.m.Revoke(e.ctx, a.ID))
		e.expect(gk.Deny, "alice", "posts:read", "")
		wantErr(t, e.m.Revoke(e.ctx, a.ID), gk.ErrNotFound)

		must(t, e.m.RemoveItem(e.ctx, "editor"))
		e.expect(gk.Deny, "bob", "posts:read", "")
		e.expect(gk.Allow, "bob", "users:manage", "")
	})

	t.Run("Rules", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		var seen []gk.RuleContext
		must(t, e.m.RegisterRule("is-author", func(_ context.Context, rc gk.RuleContext) (bool, error) {
			seen = append(seen, rc)
			return rc.Params["author"] == rc.Actor, nil
		}))
		wantErr(t, e.m.RegisterRule("is-author", func(context.Context, gk.RuleContext) (bool, error) { return true, nil }), gk.ErrExists)
		wantErr(t, e.m.RegisterRule("nil", nil), gk.ErrInvalid)

		_, err := e.m.CreateItem(e.ctx, gk.Item{Name: "posts:update-own", Type: gk.PermissionType, Rule: "missing"})
		wantErr(t, err, gk.ErrUnknownRule)
		_, err = e.m.CreateItem(e.ctx, gk.Item{Name: "posts:update-own", Type: gk.PermissionType, Rule: "is-author"})
		must(t, err)
		e.role("author")
		e.child("author", "posts:update-own")
		e.child("posts:update-own", "posts:update")
		e.assign(gk.Assignment{Subject: "alice", Item: "author", Domain: "acme"})

		d := e.decide("alice", "posts:update", "acme", map[string]any{"author": "alice"})
		if !d.Allowed() || !reflect.DeepEqual(d.Grant.Path, []string{"author", "posts:update-own", "posts:update"}) {
			t.Fatalf("own post: %+v", d)
		}
		last := seen[len(seen)-1]
		if last.Actor != "alice" || last.Holder != "alice" || last.Item != "posts:update-own" || last.Domain != "acme" || !last.Now.Equal(base) || last.Assignment != nil {
			t.Fatalf("rule context = %+v", last)
		}
		if d := e.decide("alice", "posts:update", "acme", map[string]any{"author": "bob"}); d.Allowed() {
			t.Fatal("rule must deny someone else's post")
		}
		// The rule guards the item it sits on, not the items above it.
		e.assign(gk.Assignment{Subject: "ed", Item: "editor"})
		if d := e.decide("ed", "posts:update", "", map[string]any{"author": "bob"}); !d.Allowed() {
			t.Fatal("editor path does not cross the rule and must allow")
		}
	})

	t.Run("AssignmentRule", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		must(t, e.m.RegisterRule("from-office", func(_ context.Context, rc gk.RuleContext) (bool, error) {
			if rc.Assignment == nil {
				return false, errors.New("expected assignment context")
			}
			return rc.Params["ip"] == "10.0.0.1", nil
		}))
		_, err := e.m.Assign(e.ctx, gk.Assignment{Subject: "alice", Item: "editor", Rule: "nope"})
		wantErr(t, err, gk.ErrUnknownRule)
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Rule: "from-office"})
		if !e.decide("alice", "posts:read", "", map[string]any{"ip": "10.0.0.1"}).Allowed() {
			t.Fatal("office IP must allow")
		}
		if e.decide("alice", "posts:read", "", map[string]any{"ip": "8.8.8.8"}).Allowed() {
			t.Fatal("other IP must deny")
		}
	})

	t.Run("RuleFailuresFailClosed", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		boom := errors.New("db down")
		must(t, e.m.RegisterRule("errs", func(context.Context, gk.RuleContext) (bool, error) { return false, boom }))
		must(t, e.m.RegisterRule("panics", func(context.Context, gk.RuleContext) (bool, error) { panic("bug") }))
		for _, rule := range []string{"errs", "panics"} {
			name := "guarded-" + rule
			_, err := e.m.CreateItem(e.ctx, gk.Item{Name: name, Type: gk.PermissionType, Rule: rule})
			must(t, err)
			e.child("editor", name)
		}
		e.assign(gk.Assignment{Subject: "alice", Item: "editor"})
		d, err := e.m.Check(e.ctx, gk.Request{Subject: "alice", Item: "guarded-errs"})
		if !errors.Is(err, boom) || d.Effect != gk.Deny {
			t.Fatalf("erroring rule: %v %v", d.Effect, err)
		}
		d, err = e.m.Check(e.ctx, gk.Request{Subject: "alice", Item: "guarded-panics"})
		if err == nil || d.Effect != gk.Deny {
			t.Fatalf("panicking rule: %v %v", d.Effect, err)
		}
	})

	t.Run("UnregisteredRuleAtCheckTime", func(t *testing.T) {
		// Simulates a second process that shares the store but forgot to
		// register a rule.
		store := newStore(t)
		m1 := gk.New(store)
		must(t, m1.RegisterRule("r", func(context.Context, gk.RuleContext) (bool, error) { return true, nil }))
		_, err := m1.CreateItem(context.Background(), gk.Item{Name: "p", Type: gk.PermissionType, Rule: "r"})
		must(t, err)
		_, err = m1.Assign(context.Background(), gk.Assignment{Subject: "alice", Item: "p"})
		must(t, err)
		m2 := gk.New(store)
		_, err = m2.Check(context.Background(), gk.Request{Subject: "alice", Item: "p"})
		wantErr(t, err, gk.ErrUnknownRule)
	})

	t.Run("DelegationValidation", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Domain: "acme", Delegable: true})
		for _, d := range []gk.Delegation{
			{Delegator: "alice", Delegate: "alice", Item: "editor", Domain: "acme"},
			{Delegator: "", Delegate: "bob", Item: "editor", Domain: "acme"},
			{Delegator: "alice", Delegate: "", Item: "editor", Domain: "acme"},
			{Delegator: "alice", Delegate: "bob", Item: "editor", Domain: "acme", Window: gk.Window{NotBefore: ts(9), NotAfter: ts(1)}},
		} {
			_, err := e.m.Delegate(e.ctx, d)
			wantErr(t, err, gk.ErrInvalid)
		}
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "nope", Domain: "acme"})
		wantErr(t, err, gk.ErrNotFound)
		// Holds editor only in acme, so cannot delegate it globally or elsewhere.
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "editor"})
		wantErr(t, err, gk.ErrNotDelegable)
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "editor", Domain: "globex"})
		wantErr(t, err, gk.ErrNotDelegable)
		// Cannot delegate more than you hold.
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "admin", Domain: "acme"})
		wantErr(t, err, gk.ErrNotDelegable)
		d, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "editor", Domain: "acme"})
		must(t, err)
		if len(d.ID) != 32 || !d.CreatedAt.Equal(base) {
			t.Fatalf("Delegate = %+v", d)
		}
	})

	t.Run("NonDelegableAssignment", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Domain: "acme"})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "consultant", Item: "editor", Domain: "acme"})
		wantErr(t, err, gk.ErrNotDelegable)
	})

	t.Run("DelegationToConsultant", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		asg := e.assign(gk.Assignment{Subject: "alice", Item: "editor", Domain: "acme", Delegable: true})
		del, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "consultant", Item: "editor", Domain: "acme"})
		must(t, err)

		d := e.expect(gk.Allow, "consultant", "posts:read", "acme")
		g := d.Grant
		if g.Holder != "consultant" || g.Delegation == nil || g.Delegation.ID != del.ID || g.Assignment != nil {
			t.Fatalf("delegate grant = %+v", g)
		}
		if !reflect.DeepEqual(g.Path, []string{"editor", "posts:update", "posts:read"}) {
			t.Fatalf("delegate path = %v", g.Path)
		}
		root := g.Root()
		if root.Holder != "alice" || root.Assignment == nil || root.Assignment.ID != asg.ID || g.Via != root {
			t.Fatalf("root grant = %+v", root)
		}
		e.expect(gk.Deny, "consultant", "posts:read", "globex")
		e.expect(gk.Deny, "consultant", "users:manage", "acme")

		// Revoking the company's grant to alice cuts the consultant off at once.
		must(t, e.m.Revoke(e.ctx, asg.ID))
		e.expect(gk.Deny, "consultant", "posts:read", "acme")
	})

	t.Run("RevokeDelegation", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Delegable: true})
		del, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "editor"})
		must(t, err)
		e.expect(gk.Allow, "bob", "posts:read", "acme")
		must(t, e.m.RevokeDelegation(e.ctx, del.ID))
		e.expect(gk.Deny, "bob", "posts:read", "acme")
		wantErr(t, e.m.RevokeDelegation(e.ctx, del.ID), gk.ErrNotFound)
	})

	t.Run("DelegationTimeIsIntersection", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "editor", Delegable: true, Window: gk.Window{NotAfter: ts(60)}})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "consultant", Item: "editor",
			Window: gk.Window{NotBefore: ts(10), NotAfter: ts(120)}})
		must(t, err)
		e.expect(gk.Deny, "consultant", "posts:read", "")
		e.clock.Set(ts(10))
		e.expect(gk.Allow, "consultant", "posts:read", "")
		e.clock.Set(ts(60))
		e.expect(gk.Deny, "consultant", "posts:read", "") // alice's grant ended first
	})

	t.Run("PartialDelegation", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "alice", Item: "admin", Delegable: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "auditor", Item: "posts:read"})
		must(t, err)
		e.expect(gk.Allow, "auditor", "posts:read", "")
		e.expect(gk.Deny, "auditor", "posts:update", "")
	})

	t.Run("DelegationShrinksWithDelegator", func(t *testing.T) {
		// alice delegates editor; later the company narrows alice's role.
		e := newEnv(t, newStore)
		e.blog()
		e.role("writer")
		e.child("writer", "posts:read")
		asg := e.assign(gk.Assignment{Subject: "alice", Item: "editor", Delegable: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "editor"})
		must(t, err)
		e.expect(gk.Allow, "bob", "posts:update", "")
		must(t, e.m.Revoke(e.ctx, asg.ID))
		e.assign(gk.Assignment{Subject: "alice", Item: "writer", Delegable: true})
		e.expect(gk.Allow, "bob", "posts:read", "")  // still delegated and still held
		e.expect(gk.Deny, "bob", "posts:update", "") // no longer held by alice
	})

	t.Run("Redelegation", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "company-admin", Item: "editor", Delegable: true})
		first, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "company-admin", Delegate: "agency", Item: "editor"})
		must(t, err)
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "agency", Delegate: "freelancer", Item: "editor"})
		wantErr(t, err, gk.ErrNotDelegable)

		must(t, e.m.RevokeDelegation(e.ctx, first.ID))
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "company-admin", Delegate: "agency", Item: "editor", Redelegable: true})
		must(t, err)
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "agency", Delegate: "freelancer", Item: "posts:read"})
		must(t, err)
		d := e.expect(gk.Allow, "freelancer", "posts:read", "")
		chain := []string{}
		for g := d.Grant; g != nil; g = g.Via {
			chain = append(chain, g.Holder)
		}
		if !reflect.DeepEqual(chain, []string{"freelancer", "agency", "company-admin"}) {
			t.Fatalf("chain = %v", chain)
		}
		e.expect(gk.Deny, "freelancer", "posts:update", "")
	})

	t.Run("MaxDelegationDepth", func(t *testing.T) {
		e := newEnv(t, newStore, gk.WithMaxDelegationDepth(1))
		e.blog()
		e.assign(gk.Assignment{Subject: "a", Item: "editor", Delegable: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "a", Delegate: "b", Item: "editor", Redelegable: true})
		must(t, err)
		e.expect(gk.Allow, "b", "posts:read", "")
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "b", Delegate: "c", Item: "editor"})
		wantErr(t, err, gk.ErrNotDelegable)

		// A chain stored under a looser limit is still cut at check time.
		loose := gk.New(e.m.Store(), gk.WithClock(e.clock.Now), gk.WithMaxDelegationDepth(3))
		_, err = loose.Delegate(e.ctx, gk.Delegation{Delegator: "b", Delegate: "c", Item: "editor"})
		must(t, err)
		e.expect(gk.Deny, "c", "posts:read", "")
		if d, _ := loose.Check(e.ctx, gk.Request{Subject: "c", Item: "posts:read"}); !d.Allowed() {
			t.Fatal("depth-3 manager must allow the two-hop chain")
		}

		off := gk.New(e.m.Store(), gk.WithMaxDelegationDepth(0))
		if d, _ := off.Check(e.ctx, gk.Request{Subject: "b", Item: "posts:read"}); d.Allowed() {
			t.Fatal("depth 0 must disable delegation")
		}
		_, err = off.Delegate(e.ctx, gk.Delegation{Delegator: "a", Delegate: "z", Item: "editor"})
		wantErr(t, err, gk.ErrNotDelegable)
	})

	t.Run("DelegationCycle", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		asg := e.assign(gk.Assignment{Subject: "alice", Item: "editor", Delegable: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "editor", Redelegable: true})
		must(t, err)
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "bob", Delegate: "alice", Item: "editor", Redelegable: true})
		must(t, err)
		must(t, e.m.Revoke(e.ctx, asg.ID))
		// Without the root assignment the loop must not keep itself alive.
		e.expect(gk.Deny, "alice", "posts:read", "")
		e.expect(gk.Deny, "bob", "posts:read", "")
	})

	t.Run("DelegationRulesEnforcedAtCheck", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		must(t, e.m.RegisterRule("is-author", func(_ context.Context, rc gk.RuleContext) (bool, error) {
			return rc.Params["author"] == rc.Actor, nil
		}))
		_, err := e.m.CreateItem(e.ctx, gk.Item{Name: "posts:update-own", Type: gk.PermissionType, Rule: "is-author"})
		must(t, err)
		e.assign(gk.Assignment{Subject: "alice", Item: "posts:update-own", Delegable: true})
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "bob", Item: "posts:update-own"})
		must(t, err) // rules are not evaluated when creating the delegation
		if !e.decide("bob", "posts:update-own", "", map[string]any{"author": "bob"}).Allowed() {
			t.Fatal("rule sees the actor (bob) and must allow bob's own post")
		}
		if e.decide("bob", "posts:update-own", "", map[string]any{"author": "alice"}).Allowed() {
			t.Fatal("rule must deny a post bob did not write")
		}
	})

	t.Run("ApprovalFlow", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 2, ApproverPermission: "wire:approve", TTL: time.Hour})
		params := map[string]any{"amount": 50000, "to": "acct-9"}
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme", Params: params}

		d := e.decide("alice", "wire:send", "acme", params)
		if d.Effect != gk.NeedsApproval || d.Grant == nil || d.Allowed() {
			t.Fatalf("protected check = %+v", d)
		}
		_, err := e.m.RequestApproval(e.ctx, gk.Request{Subject: "mallory", Item: "wire:send", Domain: "acme"})
		wantErr(t, err, gk.ErrDenied)
		_, err = e.m.RequestApproval(e.ctx, gk.Request{Subject: "boss1", Item: "wire:approve", Domain: "acme"})
		wantErr(t, err, gk.ErrApprovalNotRequired)

		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		if r.Status != gk.ApprovalPending || !r.ExpiresAt.Equal(base.Add(time.Hour)) || r.Requester != "alice" {
			t.Fatalf("request = %+v", r)
		}

		_, err = e.m.Vote(e.ctx, r.ID, "alice", true, "")
		wantErr(t, err, gk.ErrSelfApproval)
		_, err = e.m.Vote(e.ctx, r.ID, "mallory", true, "")
		wantErr(t, err, gk.ErrNotApprover)
		_, err = e.m.Vote(e.ctx, "nope", "boss1", true, "")
		wantErr(t, err, gk.ErrNotFound)

		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "lgtm")
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "")
		wantErr(t, err, gk.ErrExists)

		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrInsufficientApprovals)

		_, err = e.m.Vote(e.ctx, r.ID, "boss2", true, "")
		must(t, err)
		st, err := e.m.GetApproval(e.ctx, r.ID)
		must(t, err)
		if st.Approvals != 2 || st.Required != 2 || len(st.Votes) != 2 || st.Expired {
			t.Fatalf("state = %+v", st)
		}

		other := req
		other.Params = map[string]any{"amount": 99999999, "to": "acct-evil"}
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, other)
		wantErr(t, err, gk.ErrApprovalMismatch)
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, gk.Request{Subject: "alice", Item: "wire:send", Domain: "globex", Params: params})
		wantErr(t, err, gk.ErrApprovalMismatch)

		d, err = e.m.ConsumeApproval(e.ctx, r.ID, gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme",
			Params: map[string]any{"to": "acct-9", "amount": 50000}})
		must(t, err)
		if !d.Allowed() || d.Grant == nil {
			t.Fatalf("consume = %+v", d)
		}
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrApprovalClosed)
		_, err = e.m.Vote(e.ctx, r.ID, "boss3", true, "")
		wantErr(t, err, gk.ErrApprovalClosed)
	})

	t.Run("ApprovalExpiry", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "")
		must(t, err)
		e.clock.Advance(time.Hour)
		_, err = e.m.Vote(e.ctx, r.ID, "boss2", true, "")
		wantErr(t, err, gk.ErrApprovalExpired)
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrApprovalExpired)
		st, err := e.m.GetApproval(e.ctx, r.ID)
		must(t, err)
		if !st.Expired {
			t.Fatal("state must report expiry")
		}
	})

	t.Run("ApproversRecheckedAtConsume", func(t *testing.T) {
		e := newEnv(t, newStore)
		asgs := e.wire(gk.ApprovalPolicy{Required: 2, ApproverPermission: "wire:approve", TTL: time.Hour})
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		for _, a := range []string{"boss1", "boss2"} {
			_, err = e.m.Vote(e.ctx, r.ID, a, true, "")
			must(t, err)
		}
		must(t, e.m.Revoke(e.ctx, asgs["boss2"].ID))
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrInsufficientApprovals)
		_, err = e.m.Vote(e.ctx, r.ID, "boss3", true, "")
		must(t, err)
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		must(t, err)
	})

	t.Run("RequesterRecheckedAtConsume", func(t *testing.T) {
		e := newEnv(t, newStore)
		asgs := e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "")
		must(t, err)
		must(t, e.m.Revoke(e.ctx, asgs["alice"].ID))
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrDenied)
	})

	t.Run("DelegatedApproversCountOncePerRoot", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 2, ApproverPermission: "wire:approve", TTL: time.Hour, AllowDelegatedApprovers: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "boss1", Delegate: "deputy", Item: "wire:approve", Domain: "acme"})
		must(t, err)
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		for _, a := range []string{"boss1", "deputy"} {
			_, err = e.m.Vote(e.ctx, r.ID, a, true, "")
			must(t, err)
		}
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrInsufficientApprovals)
		_, err = e.m.Vote(e.ctx, r.ID, "boss2", true, "")
		must(t, err)
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		must(t, err)
	})

	t.Run("DelegatedApproversDisallowed", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "boss1", Delegate: "deputy", Item: "wire:approve", Domain: "acme"})
		must(t, err)
		r, err := e.m.RequestApproval(e.ctx, gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"})
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "deputy", true, "")
		wantErr(t, err, gk.ErrNotApprover)
	})

	t.Run("RequesterCannotApproveThroughDelegate", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour, AllowDelegatedApprovers: true})
		e.assign(gk.Assignment{Subject: "alice", Item: "wire:approve", Domain: "acme", Delegable: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "buddy", Item: "wire:approve", Domain: "acme"})
		must(t, err)
		r, err := e.m.RequestApproval(e.ctx, gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"})
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "buddy", true, "")
		wantErr(t, err, gk.ErrSelfApproval)
	})

	t.Run("Veto", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour, Veto: true})
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "")
		must(t, err)
		r, err = e.m.Vote(e.ctx, r.ID, "boss2", false, "suspicious")
		must(t, err)
		if r.Status != gk.ApprovalRejected {
			t.Fatalf("status = %s, want rejected", r.Status)
		}
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrApprovalClosed)
	})

	t.Run("RejectionWithoutVetoDoesNotBlock", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "boss2", false, "")
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "")
		must(t, err)
		st, _ := e.m.GetApproval(e.ctx, r.ID)
		if st.Approvals != 1 || st.Rejections != 1 {
			t.Fatalf("state = %+v", st)
		}
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		must(t, err)
	})

	t.Run("PolicyRemovedConsumesPlainly", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 3, ApproverPermission: "wire:approve", TTL: time.Hour})
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.UpdateItem(e.ctx, gk.Item{Name: "wire:send", Type: gk.PermissionType})
		must(t, err)
		d, err := e.m.ConsumeApproval(e.ctx, r.ID, req)
		must(t, err)
		if !d.Allowed() {
			t.Fatal("unprotected permission must allow")
		}
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrApprovalClosed)
	})

	t.Run("ConcurrentConsumeSingleUse", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "")
		must(t, err)
		const n = 8
		var wg sync.WaitGroup
		var mu sync.Mutex
		allowed := 0
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				d, err := e.m.ConsumeApproval(e.ctx, r.ID, req)
				if err != nil && !errors.Is(err, gk.ErrApprovalClosed) {
					t.Errorf("unexpected error: %v", err)
				}
				if d.Allowed() {
					mu.Lock()
					allowed++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if allowed != 1 {
			t.Fatalf("%d consumers allowed, want exactly 1", allowed)
		}
	})

	t.Run("FarFutureWindows", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.blog()
		e.assign(gk.Assignment{Subject: "future", Item: "editor",
			Window: gk.Window{NotBefore: time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC)}})
		e.assign(gk.Assignment{Subject: "forever", Item: "editor",
			Window: gk.Window{NotAfter: time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)}})
		e.expect(gk.Deny, "future", "posts:read", "")
		e.expect(gk.Allow, "forever", "posts:read", "")
		_, err := e.m.Assign(e.ctx, gk.Assignment{Subject: "x", Item: "editor",
			Window: gk.Window{NotAfter: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}})
		wantErr(t, err, gk.ErrInvalid)
	})

	t.Run("RequesterInMiddleOfApproverChain", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour, AllowDelegatedApprovers: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "boss1", Delegate: "alice", Item: "wire:approve", Domain: "acme", Redelegable: true})
		must(t, err)
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "buddy", Item: "wire:approve", Domain: "acme"})
		must(t, err)
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "buddy", true, "")
		wantErr(t, err, gk.ErrSelfApproval)
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrInsufficientApprovals)
	})

	t.Run("RequesterCannotShadowLegitApprover", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 2, ApproverPermission: "wire:approve", TTL: time.Hour, AllowDelegatedApprovers: true})
		e.assign(gk.Assignment{Subject: "alice", Item: "wire:approve", Domain: "acme", Delegable: true})
		_, err := e.m.Delegate(e.ctx, gk.Delegation{Delegator: "alice", Delegate: "deputy", Item: "wire:approve", Domain: "acme"})
		must(t, err)
		e.clock.Advance(time.Second)
		_, err = e.m.Delegate(e.ctx, gk.Delegation{Delegator: "boss1", Delegate: "deputy", Item: "wire:approve", Domain: "acme"})
		must(t, err)
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "deputy", true, "")
		must(t, err) // eligible through boss1, not through alice
		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "")
		must(t, err)
		st, err := e.m.GetApproval(e.ctx, r.ID)
		must(t, err)
		if st.Approvals != 1 {
			t.Fatalf("deputy and boss1 share root boss1; approvals = %d, want 1", st.Approvals)
		}
	})

	t.Run("ProtectedPermissionMustBeLeaf", func(t *testing.T) {
		e := newEnv(t, newStore)
		e.wire(gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour})
		e.perm("wire:send:internal")
		wantErr(t, e.m.AddChild(e.ctx, "wire:send", "wire:send:internal"), gk.ErrInvalid)

		e.perm("refund")
		e.child("refund", "wire:send:internal")
		_, err := e.m.UpdateItem(e.ctx, gk.Item{Name: "refund", Type: gk.PermissionType,
			Approval: &gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour}})
		wantErr(t, err, gk.ErrInvalid)

		// A role above a protected permission is fine: checking the
		// permission itself still needs approval.
		e.role("treasury")
		e.child("treasury", "wire:send")
		e.assign(gk.Assignment{Subject: "tess", Item: "treasury", Domain: "acme"})
		e.expect(gk.NeedsApproval, "tess", "wire:send", "acme")
	})

	t.Run("ApprovalsDieWithPermission", func(t *testing.T) {
		e := newEnv(t, newStore)
		p := gk.ApprovalPolicy{Required: 1, ApproverPermission: "wire:approve", TTL: time.Hour}
		e.wire(p)
		req := gk.Request{Subject: "alice", Item: "wire:send", Domain: "acme"}
		r, err := e.m.RequestApproval(e.ctx, req)
		must(t, err)
		_, err = e.m.Vote(e.ctx, r.ID, "boss1", true, "")
		must(t, err)
		must(t, e.m.RemoveItem(e.ctx, "wire:send"))
		_, err = e.m.CreateItem(e.ctx, gk.Item{Name: "wire:send", Type: gk.PermissionType, Approval: &p})
		must(t, err)
		e.assign(gk.Assignment{Subject: "alice", Item: "wire:send", Domain: "acme"})
		_, err = e.m.ConsumeApproval(e.ctx, r.ID, req)
		wantErr(t, err, gk.ErrNotFound)
	})
}

// wire sets up a protected wire:send permission in domain acme: alice may
// send, boss1..boss3 may approve. It returns assignments by subject.
func (e *env) wire(p gk.ApprovalPolicy) map[string]gk.Assignment {
	e.t.Helper()
	e.perm("wire:approve")
	_, err := e.m.CreateItem(e.ctx, gk.Item{Name: "wire:send", Type: gk.PermissionType, Approval: &p})
	must(e.t, err)
	out := map[string]gk.Assignment{
		"alice": e.assign(gk.Assignment{Subject: "alice", Item: "wire:send", Domain: "acme"}),
	}
	for _, b := range []string{"boss1", "boss2", "boss3"} {
		out[b] = e.assign(gk.Assignment{Subject: b, Item: "wire:approve", Domain: "acme", Delegable: true})
	}
	return out
}
