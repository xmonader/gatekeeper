package gatekeeper

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// Manager is the entry point: it validates writes, then delegates
// persistence to a Store, and evaluates access checks. It is safe for
// concurrent use.
type Manager struct {
	store Store
	now   func() time.Time

	rulesMu sync.RWMutex
	rules   map[string]RuleFunc

	maxDepth int
}

// Option configures a Manager.
type Option func(*Manager)

// WithClock overrides the time source used for windows, expiry and
// timestamps. Intended for tests and simulations.
func WithClock(now func() time.Time) Option {
	return func(m *Manager) { m.now = now }
}

// New returns a Manager backed by store. It panics if store is nil.
func New(store Store, opts ...Option) *Manager {
	if store == nil {
		panic("gatekeeper: nil Store")
	}
	m := &Manager{store: store, now: time.Now, rules: map[string]RuleFunc{}, maxDepth: DefaultMaxDelegationDepth}
	for _, o := range opts {
		o(m)
	}
	return m
}

// Store returns the underlying store for read access. Writes made directly
// to the store bypass the Manager's validation.
func (m *Manager) Store() Store { return m.store }

// clock returns the current time in UTC without a monotonic reading, so
// values round-trip through stores unchanged.
func (m *Manager) clock() time.Time { return m.now().UTC().Round(0) }

// auditCtx stamps the Manager clock on ctx so the store records the audit
// entry with the same time source as the rest of the change.
func (m *Manager) auditCtx(ctx context.Context) context.Context {
	return withAuditTime(ctx, m.clock())
}

// ListAudit returns audit entries matching f, ascending by Seq. See
// AuditFilter for paging.
func (m *Manager) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	return m.store.ListAudit(ctx, f)
}

// LatestAuditSeq returns the highest audit Seq issued so far. It changes on
// every state change, including those that affect Check results, so it can
// serve as a revision number for cache invalidation.
func (m *Manager) LatestAuditSeq(ctx context.Context) (uint64, error) {
	return m.store.LatestAuditSeq(ctx)
}

// PruneAudit deletes audit entries older than before and returns how many
// were removed. Sequence numbers keep increasing.
func (m *Manager) PruneAudit(ctx context.Context, before time.Time) (int, error) {
	return m.store.PruneAudit(ctx, before)
}

// sync lets a caching store refresh itself before an operation reads
// through it. It is a no-op for stores that do not implement Syncer.
func (m *Manager) sync(ctx context.Context) error {
	if s, ok := m.store.(Syncer); ok {
		return s.Sync(ctx)
	}
	return nil
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("gatekeeper: crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b[:])
}

func (m *Manager) validateItem(it Item) error {
	if err := validateName("item name", it.Name); err != nil {
		return err
	}
	if !it.Type.Valid() {
		return fmt.Errorf("%w: item %q has invalid type %d", ErrInvalid, it.Name, it.Type)
	}
	if it.Approval != nil {
		if it.Type != PermissionType {
			return fmt.Errorf("%w: approval policy on %s %q; only permissions can require approval", ErrInvalid, it.Type, it.Name)
		}
		if err := it.Approval.validate(); err != nil {
			return err
		}
	}
	return m.requireRule(it.Rule)
}

// CreateItem adds a role or permission. Timestamps are set by the Manager.
func (m *Manager) CreateItem(ctx context.Context, it Item) (Item, error) {
	if err := m.validateItem(it); err != nil {
		return Item{}, err
	}
	now := m.clock()
	it.CreatedAt, it.UpdatedAt = now, now
	if err := m.store.CreateItem(m.auditCtx(ctx), it); err != nil {
		return Item{}, err
	}
	return it, nil
}

// UpdateItem replaces an item's mutable fields (description, rule,
// approval policy). The type cannot change.
func (m *Manager) UpdateItem(ctx context.Context, it Item) (Item, error) {
	if err := m.validateItem(it); err != nil {
		return Item{}, err
	}
	if err := m.sync(ctx); err != nil {
		return Item{}, err
	}
	cur, err := m.store.GetItem(ctx, it.Name)
	if err != nil {
		return Item{}, err
	}
	if cur.Type != it.Type {
		return Item{}, fmt.Errorf("%w: cannot change %q from %s to %s", ErrInvalid, it.Name, cur.Type, it.Type)
	}
	if it.Approval != nil && cur.Approval == nil {
		kids, err := m.store.Children(ctx, it.Name)
		if err != nil {
			return Item{}, err
		}
		if len(kids) > 0 {
			return Item{}, fmt.Errorf("%w: %q has children; an approval-protected permission must be a leaf", ErrInvalid, it.Name)
		}
	}
	it.CreatedAt, it.UpdatedAt = cur.CreatedAt, m.clock()
	if err := m.store.UpdateItem(m.auditCtx(ctx), it); err != nil {
		return Item{}, err
	}
	return it, nil
}

// RemoveItem deletes an item with its edges, assignments and delegations.
func (m *Manager) RemoveItem(ctx context.Context, name string) error {
	return m.store.DeleteItem(m.auditCtx(ctx), name)
}

// AddChild makes parent grant everything child grants. A permission may
// contain permissions but not roles, and an approval-protected permission
// may contain nothing: otherwise holding it would grant its children
// without approval.
//
// These type checks run before the store's atomic insert, so a concurrent
// UpdateItem adding an approval policy to parent can race with it.
// Serialize hierarchy administration if that matters to you.
func (m *Manager) AddChild(ctx context.Context, parent, child string) error {
	if err := m.sync(ctx); err != nil {
		return err
	}
	p, err := m.store.GetItem(ctx, parent)
	if err != nil {
		return err
	}
	c, err := m.store.GetItem(ctx, child)
	if err != nil {
		return err
	}
	if p.Type == PermissionType && c.Type == RoleType {
		return fmt.Errorf("%w: permission %q cannot contain role %q", ErrInvalid, parent, child)
	}
	if p.Approval != nil {
		return fmt.Errorf("%w: %q requires approval and must stay a leaf", ErrInvalid, parent)
	}
	return m.store.AddChild(m.auditCtx(ctx), parent, child)
}

// RemoveChild removes a hierarchy edge.
func (m *Manager) RemoveChild(ctx context.Context, parent, child string) error {
	return m.store.RemoveChild(m.auditCtx(ctx), parent, child)
}

// Assign grants an item to a subject. If a.ID is empty one is generated;
// supplying an ID keeps it stable across systems (for example when
// importing). CreatedAt is set by the Manager.
func (m *Manager) Assign(ctx context.Context, a Assignment) (Assignment, error) {
	if err := validateName("subject", a.Subject); err != nil {
		return Assignment{}, err
	}
	if err := validateName("item", a.Item); err != nil {
		return Assignment{}, err
	}
	if err := validateDomain(a.Domain); err != nil {
		return Assignment{}, err
	}
	if !a.Window.Valid() {
		return Assignment{}, fmt.Errorf("%w: assignment window is empty", ErrInvalid)
	}
	if err := m.requireRule(a.Rule); err != nil {
		return Assignment{}, err
	}
	if a.Deny && a.Delegable {
		return Assignment{}, fmt.Errorf("%w: a deny assignment cannot be delegable", ErrInvalid)
	}
	if a.ID == "" {
		a.ID = newID()
	} else if err := validateName("assignment id", a.ID); err != nil {
		return Assignment{}, err
	}
	a.CreatedAt = m.clock()
	if err := m.store.CreateAssignment(m.auditCtx(ctx), a); err != nil {
		return Assignment{}, err
	}
	return a, nil
}

// Revoke deletes an assignment, allow or deny.
func (m *Manager) Revoke(ctx context.Context, assignmentID string) error {
	return m.store.DeleteAssignment(m.auditCtx(ctx), assignmentID)
}
