package gatekeeper

import (
	"context"
	"fmt"
)

// DefaultMaxDelegationDepth bounds delegation chains when no option is set.
const DefaultMaxDelegationDepth = 3

// WithMaxDelegationDepth sets how many delegation hops a chain may have
// between the requesting subject and the root assignment. Zero disables
// delegation entirely.
func WithMaxDelegationDepth(n int) Option {
	return func(m *Manager) {
		if n < 0 {
			n = 0
		}
		m.maxDepth = n
	}
}

// Delegate lets d.Delegator pass d.Item (in d.Domain) to d.Delegate.
//
// The delegator must hold the item right now through a delegable grant:
// an assignment with Delegable set, or a delegation with Redelegable set,
// within the depth limit. Rules are not evaluated here because they
// usually depend on request parameters; they are enforced at check time.
//
// Holding is re-evaluated on every check, so the delegate's access never
// outlives or exceeds the delegator's: it ends when the delegator's grant
// expires or is revoked, and covers only items the delegator still holds.
func (m *Manager) Delegate(ctx context.Context, d Delegation) (Delegation, error) {
	if err := validateName("delegator", d.Delegator); err != nil {
		return Delegation{}, err
	}
	if err := validateName("delegate", d.Delegate); err != nil {
		return Delegation{}, err
	}
	if d.Delegator == d.Delegate {
		return Delegation{}, fmt.Errorf("%w: %q cannot delegate to themselves", ErrInvalid, d.Delegator)
	}
	if err := validateName("item", d.Item); err != nil {
		return Delegation{}, err
	}
	if err := validateDomain(d.Domain); err != nil {
		return Delegation{}, err
	}
	if !d.Window.Valid() {
		return Delegation{}, fmt.Errorf("%w: delegation window is empty", ErrInvalid)
	}
	if m.maxDepth == 0 {
		return Delegation{}, fmt.Errorf("%w: delegation is disabled", ErrNotDelegable)
	}
	if err := m.sync(ctx); err != nil {
		return Delegation{}, err
	}
	if d.ID == "" {
		d.ID = newID()
	} else if err := validateName("delegation id", d.ID); err != nil {
		return Delegation{}, err
	}

	e := m.newEvaluator(ctx, Request{Subject: d.Delegator, Item: d.Item, Domain: d.Domain})
	e.structural = true
	if _, err := e.item(d.Item); err != nil {
		return Delegation{}, err
	}
	// Depth 1: the delegator sits one hop above the delegate.
	g, err := e.holds(d.Delegator, 1, true)
	if err != nil {
		return Delegation{}, err
	}
	if g == nil {
		return Delegation{}, fmt.Errorf("%q delegating %q in domain %q: %w", d.Delegator, d.Item, d.Domain, ErrNotDelegable)
	}

	d.CreatedAt = m.clock()
	if err := m.store.CreateDelegation(m.auditCtx(ctx), d); err != nil {
		return Delegation{}, err
	}
	return d, nil
}

// RevokeDelegation deletes a delegation. Delegations further down the chain
// stop working immediately because their delegator no longer holds the item.
func (m *Manager) RevokeDelegation(ctx context.Context, id string) error {
	return m.store.DeleteDelegation(m.auditCtx(ctx), id)
}
