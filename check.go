package gatekeeper

import (
	"context"
	"fmt"
	"time"
)

// Request asks whether Subject may use Item in Domain. Params are passed to
// rules and, for approval-protected permissions, bind an approval to this
// exact request.
type Request struct {
	Subject string
	Item    string
	Domain  string
	Params  map[string]any
}

func (r Request) validate() error {
	if err := validateName("subject", r.Subject); err != nil {
		return err
	}
	if err := validateName("item", r.Item); err != nil {
		return err
	}
	return validateDomain(r.Domain)
}

// Effect is the outcome of an access check.
type Effect uint8

const (
	Deny Effect = iota
	Allow
	// NeedsApproval means the subject holds the permission but it is
	// protected by an approval policy; see RequestApproval.
	NeedsApproval
)

func (e Effect) String() string {
	switch e {
	case Deny:
		return "deny"
	case Allow:
		return "allow"
	case NeedsApproval:
		return "needs-approval"
	default:
		return fmt.Sprintf("Effect(%d)", uint8(e))
	}
}

// Decision is the result of Check. The zero value denies.
type Decision struct {
	Effect Effect
	// Grant explains why the subject holds the item. Nil on Deny.
	Grant *Grant
}

// Allowed reports whether the decision permits the action right now.
func (d Decision) Allowed() bool { return d.Effect == Allow }

// Grant is one link in the chain that gives Holder the requested item.
// Exactly one of Assignment or Delegation is set. For a delegation, Via is
// the delegator's own grant, recursively.
type Grant struct {
	Holder string
	// Path lists items from the one granted down to the requested item.
	Path       []string
	Assignment *Assignment
	Delegation *Delegation
	Via        *Grant
}

// Root returns the grant at the top of a delegation chain: the assignment
// that the whole chain derives from.
func (g *Grant) Root() *Grant {
	for g.Via != nil {
		g = g.Via
	}
	return g
}

// Check decides whether req.Subject holds req.Item in req.Domain now.
// It fails closed: any error comes with a Deny decision. An unknown item
// yields ErrNotFound so typos surface instead of silently denying.
func (m *Manager) Check(ctx context.Context, req Request) (Decision, error) {
	return m.decide(ctx, req, "")
}

// decide is Check with an optional subject that may not appear anywhere in
// a delegation chain (used to keep requesters out of approver chains).
func (m *Manager) decide(ctx context.Context, req Request, exclude string) (Decision, error) {
	if err := req.validate(); err != nil {
		return Decision{}, err
	}
	e := m.newEvaluator(ctx, req)
	e.exclude = exclude
	it, err := e.item(req.Item)
	if err != nil {
		return Decision{}, err
	}
	g, err := e.holds(req.Subject, req.Item, 0, false)
	if err != nil || g == nil {
		return Decision{}, err
	}
	if it.Approval != nil {
		return Decision{Effect: NeedsApproval, Grant: g}, nil
	}
	return Decision{Effect: Allow, Grant: g}, nil
}

// evaluator holds per-check state: the request, a fixed evaluation time and
// caches of hierarchy lookups.
type evaluator struct {
	m       *Manager
	ctx     context.Context
	now     time.Time
	req     Request
	items   map[string]Item
	parents map[string][]string
	// visiting holds subjects on the current delegation chain, to stop
	// delegation cycles.
	visiting map[string]bool
	// structural skips rules: it answers "could this subject hold the
	// item" without request parameters.
	structural bool
	// exclude, if set, is a subject no delegation chain may pass through.
	exclude string
}

func (m *Manager) newEvaluator(ctx context.Context, req Request) *evaluator {
	return &evaluator{
		m: m, ctx: ctx, now: m.clock(), req: req,
		items: map[string]Item{}, parents: map[string][]string{}, visiting: map[string]bool{},
	}
}

func (e *evaluator) item(name string) (Item, error) {
	if it, ok := e.items[name]; ok {
		return it, nil
	}
	it, err := e.m.store.GetItem(e.ctx, name)
	if err != nil {
		return Item{}, err
	}
	e.items[name] = it
	return it, nil
}

func (e *evaluator) parentsOf(name string) ([]string, error) {
	if ps, ok := e.parents[name]; ok {
		return ps, nil
	}
	ps, err := e.m.store.Parents(e.ctx, name)
	if err != nil {
		return nil, err
	}
	e.parents[name] = ps
	return ps, nil
}

func (e *evaluator) ruleContext(holder, item string, a *Assignment) RuleContext {
	return RuleContext{Actor: e.req.Subject, Holder: holder, Item: item, Domain: e.req.Domain,
		Params: e.req.Params, Assignment: a, Now: e.now}
}

func (e *evaluator) passes(ruleName string, rc RuleContext) (bool, error) {
	if ruleName == "" || e.structural {
		return true, nil
	}
	fn, err := e.m.rule(ruleName)
	if err != nil {
		return false, err
	}
	return runRule(e.ctx, ruleName, fn, rc)
}

// itemPasses evaluates the rule attached to an item, if any, for holder.
func (e *evaluator) itemPasses(holder, name string) (bool, error) {
	it, err := e.item(name)
	if err != nil {
		return false, err
	}
	return e.passes(it.Rule, e.ruleContext(holder, name, nil))
}

// ancestors returns every item that grants target (target included) to
// holder, mapped to the shortest path from that item down to target. An
// item whose rule fails for holder is pruned along with any ancestor
// reachable only through it.
func (e *evaluator) ancestors(holder, target string) (map[string][]string, error) {
	paths := map[string][]string{}
	if ok, err := e.itemPasses(holder, target); err != nil || !ok {
		return paths, err
	}
	paths[target] = []string{target}
	pruned := map[string]bool{}
	queue := []string{target}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		ps, err := e.parentsOf(n)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			if _, seen := paths[p]; seen || pruned[p] {
				continue
			}
			ok, err := e.itemPasses(holder, p)
			if err != nil {
				return nil, err
			}
			if !ok {
				pruned[p] = true
				continue
			}
			paths[p] = append([]string{p}, paths[n]...)
			queue = append(queue, p)
		}
	}
	return paths, nil
}

// holds finds a grant giving holder the target item in the request's
// domain at evaluation time. depth counts delegation hops from the
// requesting subject. delegableOnly restricts it to grants the holder may
// pass on. Direct assignments are preferred over delegations.
func (e *evaluator) holds(holder, target string, depth int, delegableOnly bool) (*Grant, error) {
	anc, err := e.ancestors(holder, target)
	if err != nil {
		return nil, err
	}
	as, err := e.m.store.AssignmentsBySubject(e.ctx, holder)
	if err != nil {
		return nil, err
	}
	for i := range as {
		a := as[i]
		path, ok := anc[a.Item]
		if !ok || !domainCovers(a.Domain, e.req.Domain) || !a.Window.Contains(e.now) {
			continue
		}
		if delegableOnly && !a.Delegable {
			continue
		}
		ok, err := e.passes(a.Rule, e.ruleContext(holder, a.Item, &a))
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		return &Grant{Holder: holder, Path: path, Assignment: &a}, nil
	}
	if depth >= e.m.maxDepth {
		return nil, nil
	}
	return e.holdsViaDelegation(holder, target, depth, delegableOnly, anc)
}

func (e *evaluator) holdsViaDelegation(holder, target string, depth int, delegableOnly bool, anc map[string][]string) (*Grant, error) {
	ds, err := e.m.store.DelegationsTo(e.ctx, holder)
	if err != nil {
		return nil, err
	}
	e.visiting[holder] = true
	defer delete(e.visiting, holder)
	for i := range ds {
		d := ds[i]
		path, ok := anc[d.Item]
		if !ok || !domainCovers(d.Domain, e.req.Domain) || !d.Window.Contains(e.now) {
			continue
		}
		if (delegableOnly && !d.Redelegable) || e.visiting[d.Delegator] || d.Delegator == e.exclude {
			continue
		}
		// The delegator must still hold the target itself, delegably. This
		// makes the delegate's access the live intersection of what was
		// delegated and what the delegator has.
		via, err := e.holds(d.Delegator, target, depth+1, true)
		if err != nil {
			return nil, err
		}
		if via != nil {
			return &Grant{Holder: holder, Path: path, Delegation: &d, Via: via}, nil
		}
	}
	return nil, nil
}
