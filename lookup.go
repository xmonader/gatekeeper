package gatekeeper

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// LookupOptions tune Subjects and Permissions.
type LookupOptions struct {
	// Params are passed to rules exactly as Request.Params is for Check.
	Params map[string]any
	// IncludeConditional also reports candidates that Check would deny
	// with Params, but that hold the item once rules are ignored. Such
	// entries have Conditional set: they are "allowed only if the rules on
	// the path pass", for example "edit own posts". Without it, only
	// entries Check allows (or marks NeedsApproval) are returned.
	IncludeConditional bool
}

// SubjectAccess is one subject that holds an item. Effect, Grant and
// Conditional follow Check's Decision; when Conditional is set they describe
// the grant found with rules ignored, and the rules still have to pass.
type SubjectAccess struct {
	Subject     string
	Effect      Effect
	Grant       *Grant
	Conditional bool
}

// ItemAccess is one role or permission a subject holds. Fields follow
// SubjectAccess.
type ItemAccess struct {
	Item        string
	Type        ItemType
	Effect      Effect
	Grant       *Grant
	Conditional bool
}

// Subjects lists the subjects that hold item in domain now, sorted by
// subject name. It answers "who can do X here".
//
// Every result is confirmed by the evaluation Check uses, so Subjects never
// reports a subject Check would deny (unless Conditional is set, see
// LookupOptions). Candidates come from the store: subjects assigned the item
// or any ancestor of it, and delegates of delegations on such items. A
// delegation chain of any length is found because each of its links is a
// delegation on one of those items.
//
// Cost: one hierarchy walk up from item, two indexed store reads per
// ancestor, then one Check-equivalent evaluation per candidate. Hierarchy
// and per-subject store reads are cached for the query, but rules and
// delegation denials are not shared between candidates because rules see the
// requesting subject (RuleContext.Actor). Results are not a snapshot: a
// concurrent write may or may not be reflected, as with Check.
//
// An unknown item yields ErrNotFound. A rule error fails the query.
func (m *Manager) Subjects(ctx context.Context, item, domain string, opts LookupOptions) ([]SubjectAccess, error) {
	if err := validateName("item", item); err != nil {
		return nil, err
	}
	if err := validateDomain(domain); err != nil {
		return nil, err
	}
	if err := m.sync(ctx); err != nil {
		return nil, err
	}
	q := newQuery(m)
	if _, err := q.store.GetItem(ctx, item); err != nil {
		return nil, err
	}
	anc, err := q.ancestorsOf(ctx, item)
	if err != nil {
		return nil, err
	}
	cands := map[string]bool{}
	for _, name := range anc {
		as, err := q.store.AssignmentsByItem(ctx, name)
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			if domainCovers(a.Domain, domain) && a.Window.Contains(q.now) {
				cands[a.Subject] = true
			}
		}
		if m.maxDepth == 0 {
			continue
		}
		ds, err := q.store.DelegationsByItem(ctx, name)
		if err != nil {
			return nil, err
		}
		for _, d := range ds {
			if domainCovers(d.Domain, domain) && d.Window.Contains(q.now) {
				cands[d.Delegate] = true
			}
		}
	}
	var out []SubjectAccess
	for _, s := range sortedKeys(cands) {
		d, cond, err := q.confirm(ctx, Request{Subject: s, Item: item, Domain: domain, Params: opts.Params}, opts)
		if err != nil {
			return nil, fmt.Errorf("subject %q on %q: %w", s, item, err)
		}
		if d.Effect != Deny {
			out = append(out, SubjectAccess{Subject: s, Effect: d.Effect, Grant: d.Grant, Conditional: cond})
		}
	}
	return out, nil
}

// Permissions lists the items (roles and permissions) subject holds in
// domain now, sorted by item name. It answers "what can S do here".
//
// Like Subjects, every result is confirmed by the evaluation Check uses.
// Candidates are all descendants of the items the subject is assigned, or
// has been delegated, in a domain covering domain.
//
// Cost: one downward walk from the subject's root items, then one
// Check-equivalent evaluation per descendant (each walks that item's
// ancestors). That is O(descendants x ancestors) on a dense hierarchy; cache
// sharing is as described on Subjects. The context is checked between
// candidates, so a deadline bounds the work.
//
// A subject with no grants yields an empty result, not an error.
func (m *Manager) Permissions(ctx context.Context, subject, domain string, opts LookupOptions) ([]ItemAccess, error) {
	if err := validateName("subject", subject); err != nil {
		return nil, err
	}
	if err := validateDomain(domain); err != nil {
		return nil, err
	}
	if err := m.sync(ctx); err != nil {
		return nil, err
	}
	q := newQuery(m)
	var roots []string
	as, err := q.store.AssignmentsBySubject(ctx, subject)
	if err != nil {
		return nil, err
	}
	for _, a := range as {
		if domainCovers(a.Domain, domain) && a.Window.Contains(q.now) {
			roots = append(roots, a.Item)
		}
	}
	if m.maxDepth > 0 {
		ds, err := q.store.DelegationsTo(ctx, subject)
		if err != nil {
			return nil, err
		}
		for _, d := range ds {
			if domainCovers(d.Domain, domain) && d.Window.Contains(q.now) {
				roots = append(roots, d.Item)
			}
		}
	}
	cands, err := q.descendantsOf(ctx, roots)
	if err != nil {
		return nil, err
	}
	var out []ItemAccess
	for _, name := range cands {
		d, cond, err := q.confirm(ctx, Request{Subject: subject, Item: name, Domain: domain, Params: opts.Params}, opts)
		if err != nil {
			return nil, fmt.Errorf("subject %q on %q: %w", subject, name, err)
		}
		if d.Effect == Deny {
			continue
		}
		it, err := q.store.GetItem(ctx, name)
		if err != nil {
			return nil, err
		}
		out = append(out, ItemAccess{Item: name, Type: it.Type, Effect: d.Effect, Grant: d.Grant, Conditional: cond})
	}
	return out, nil
}

// Filter evaluates req once per candidate parameter set and reports which
// are allowed: result[i] is true exactly when Check with Params set to
// candidates[i] returns Allow. NeedsApproval counts as false, as
// Decision.Allowed does. Use it to answer "which of these posts can S edit".
//
// req.Params must be nil because each candidate supplies its own; otherwise
// Filter returns ErrInvalid. The hierarchy, assignments and delegations are
// read from the store once for the whole call and one clock reading is used,
// so N candidates cost far fewer store reads than N Checks. Rules still run
// per candidate. The first error (unknown item, rule failure) fails the call
// and returns no partial result.
func (m *Manager) Filter(ctx context.Context, req Request, candidates []map[string]any) ([]bool, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	if req.Params != nil {
		return nil, fmt.Errorf("%w: Filter takes parameters from candidates, not Request.Params", ErrInvalid)
	}
	if err := m.sync(ctx); err != nil {
		return nil, err
	}
	q := newQuery(m)
	if _, err := q.store.GetItem(ctx, req.Item); err != nil {
		return nil, err
	}
	out := make([]bool, len(candidates))
	for i, params := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r := req
		r.Params = params
		d, err := m.decideIn(ctx, r, "", q.store, q.now, false)
		if err != nil {
			return nil, fmt.Errorf("candidate %d: %w", i, err)
		}
		out[i] = d.Allowed()
	}
	return out, nil
}

// query is the state shared by the candidates of one reverse lookup: a
// store read cache and a fixed evaluation time. Nothing request-specific is
// shared; each candidate gets a fresh evaluator because rules observe the
// requesting subject and Params, and the evaluator's denial memo depends on
// both.
type query struct {
	m     *Manager
	store *queryStore
	now   time.Time
}

func newQuery(m *Manager) *query {
	return &query{m: m, store: newQueryStore(m.store), now: m.clock()}
}

// confirm runs Check's evaluation for req. If it denies and conditionals are
// wanted, it re-runs with rules skipped; a grant found that way is reported
// as conditional.
func (q *query) confirm(ctx context.Context, req Request, opts LookupOptions) (Decision, bool, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, false, err
	}
	d, err := q.m.decideIn(ctx, req, "", q.store, q.now, false)
	if err != nil || d.Effect != Deny || !opts.IncludeConditional {
		return d, false, err
	}
	d, err = q.m.decideIn(ctx, req, "", q.store, q.now, true)
	return d, d.Effect != Deny, err
}

// ancestorsOf returns item and every item above it, sorted. Rules are not
// evaluated: the result is a superset of what any evaluation can reach.
func (q *query) ancestorsOf(ctx context.Context, item string) ([]string, error) {
	return q.walk(ctx, []string{item}, q.store.Parents)
}

// descendantsOf returns the roots and every item below them, sorted.
func (q *query) descendantsOf(ctx context.Context, roots []string) ([]string, error) {
	return q.walk(ctx, roots, q.store.Children)
}

func (q *query) walk(ctx context.Context, start []string, next func(context.Context, string) ([]string, error)) ([]string, error) {
	seen := map[string]bool{}
	queue := append([]string(nil), start...)
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if seen[n] {
			continue
		}
		seen[n] = true
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ns, err := next(ctx, n)
		if err != nil {
			return nil, err
		}
		queue = append(queue, ns...)
	}
	return sortedKeys(seen), nil
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// queryStore memoizes the reads evaluation repeats across candidates. It is
// used by one goroutine for one query, so it needs no locking, and callers
// must treat returned slices as read-only. Errors are not cached.
type queryStore struct {
	Store
	items    map[string]Item
	parents  map[string][]string
	children map[string][]string
	bySubj   map[string][]Assignment
	delTo    map[string][]Delegation
	byItem   map[string][]Assignment
	delItem  map[string][]Delegation
}

func newQueryStore(s Store) *queryStore {
	return &queryStore{
		Store: s, items: map[string]Item{}, parents: map[string][]string{}, children: map[string][]string{},
		bySubj: map[string][]Assignment{}, delTo: map[string][]Delegation{},
		byItem: map[string][]Assignment{}, delItem: map[string][]Delegation{},
	}
}

func cached[V any](c map[string]V, key string, load func() (V, error)) (V, error) {
	if v, ok := c[key]; ok {
		return v, nil
	}
	v, err := load()
	if err != nil {
		var zero V
		return zero, err
	}
	c[key] = v
	return v, nil
}

func (s *queryStore) GetItem(ctx context.Context, n string) (Item, error) {
	return cached(s.items, n, func() (Item, error) { return s.Store.GetItem(ctx, n) })
}

func (s *queryStore) Parents(ctx context.Context, n string) ([]string, error) {
	return cached(s.parents, n, func() ([]string, error) { return s.Store.Parents(ctx, n) })
}

func (s *queryStore) Children(ctx context.Context, n string) ([]string, error) {
	return cached(s.children, n, func() ([]string, error) { return s.Store.Children(ctx, n) })
}

func (s *queryStore) AssignmentsBySubject(ctx context.Context, n string) ([]Assignment, error) {
	return cached(s.bySubj, n, func() ([]Assignment, error) { return s.Store.AssignmentsBySubject(ctx, n) })
}

func (s *queryStore) DelegationsTo(ctx context.Context, n string) ([]Delegation, error) {
	return cached(s.delTo, n, func() ([]Delegation, error) { return s.Store.DelegationsTo(ctx, n) })
}

func (s *queryStore) AssignmentsByItem(ctx context.Context, n string) ([]Assignment, error) {
	return cached(s.byItem, n, func() ([]Assignment, error) { return s.Store.AssignmentsByItem(ctx, n) })
}

func (s *queryStore) DelegationsByItem(ctx context.Context, n string) ([]Delegation, error) {
	return cached(s.delItem, n, func() ([]Delegation, error) { return s.Store.DelegationsByItem(ctx, n) })
}
