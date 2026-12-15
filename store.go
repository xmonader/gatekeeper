package gatekeeper

import (
	"context"
	"time"
)

// Syncer is an optional interface for stores that cache reads. Manager
// calls Sync once at the start of every operation that evaluates access
// (Check, Delegate, approval requests, votes and consumption), so a caching
// store can notice writes made through other processes before it answers.
// Decorators around such a store must forward Sync, or it is never called.
// A Sync error aborts the operation, which fails closed.
type Syncer interface {
	Sync(ctx context.Context) error
}

// Store persists gatekeeper state. Implementations must be safe for
// concurrent use and must return copies, never shared mutable state.
// List methods return results in a deterministic order: items, children
// and parents by name; assignments and delegations by CreatedAt then ID;
// votes by At then Approver.
//
// Stores must round-trip times exactly (to the nanosecond) for years 1
// through 9999.
//
// Stores enforce structural integrity (existence, uniqueness, acyclicity,
// cascades) and the hierarchy rules in ValidateEdge and ValidateItemUpdate,
// which must hold atomically with the write. Other validation lives in
// Manager.
type Store interface {
	// CreateItem fails with ErrExists if the name is taken.
	CreateItem(ctx context.Context, it Item) error
	// UpdateItem replaces the stored item; ErrNotFound if missing. It fails
	// with the error from ValidateItemUpdate, checked atomically with the
	// write.
	UpdateItem(ctx context.Context, it Item) error
	GetItem(ctx context.Context, name string) (Item, error)
	// DeleteItem removes the item with its hierarchy edges, assignments,
	// delegations, and approval requests (with votes) for it.
	DeleteItem(ctx context.Context, name string) error
	ListItems(ctx context.Context) ([]Item, error)

	// AddChild fails with ErrNotFound if either item is missing, ErrExists
	// if the edge exists, ErrCycle if it would create a cycle, or the error
	// from ValidateEdge. The checks and insert must be atomic, also with
	// respect to UpdateItem on parent.
	AddChild(ctx context.Context, parent, child string) error
	RemoveChild(ctx context.Context, parent, child string) error
	Children(ctx context.Context, name string) ([]string, error)
	Parents(ctx context.Context, name string) ([]string, error)

	// CreateAssignment fails with ErrNotFound if the item is missing and
	// ErrExists if the ID is taken.
	CreateAssignment(ctx context.Context, a Assignment) error
	GetAssignment(ctx context.Context, id string) (Assignment, error)
	DeleteAssignment(ctx context.Context, id string) error
	AssignmentsBySubject(ctx context.Context, subject string) ([]Assignment, error)
	ListAssignments(ctx context.Context) ([]Assignment, error)

	// CreateDelegation fails with ErrNotFound if the item is missing and
	// ErrExists if the ID is taken.
	CreateDelegation(ctx context.Context, d Delegation) error
	GetDelegation(ctx context.Context, id string) (Delegation, error)
	DeleteDelegation(ctx context.Context, id string) error
	DelegationsTo(ctx context.Context, delegate string) ([]Delegation, error)
	DelegationsFrom(ctx context.Context, delegator string) ([]Delegation, error)
	ListDelegations(ctx context.Context) ([]Delegation, error)

	// CreateApprovalRequest fails with ErrNotFound if the permission is
	// missing and ErrExists if the ID is taken.
	CreateApprovalRequest(ctx context.Context, r ApprovalRequest) error
	GetApprovalRequest(ctx context.Context, id string) (ApprovalRequest, error)
	// AddVote fails with ErrNotFound if the request is missing and
	// ErrExists if the approver already voted.
	AddVote(ctx context.Context, v Vote) error
	Votes(ctx context.Context, requestID string) ([]Vote, error)
	// TransitionApprovalRequest atomically moves a request from status
	// `from` to `to`, setting ClosedAt. It fails with ErrConflict if the
	// current status is not `from`.
	TransitionApprovalRequest(ctx context.Context, id string, from, to ApprovalStatus, closedAt time.Time) error

	// Every mutation above appends an AuditEntry in the same transaction
	// (memory stores: under the same lock), taking the actor and time from
	// AuditInfoFromContext via NewAuditEntry. A failed mutation leaves no
	// entry. Cascaded rows of DeleteItem are summarised in its entry.

	// ListAudit returns entries ascending by Seq, at most
	// AuditFilter.ClampedLimit of them. Page with AfterSeq.
	ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error)
	// LatestAuditSeq returns the highest Seq ever issued (0 if none). It
	// changes on every mutation, so it doubles as a revision number, and
	// it does not go back after PruneAudit.
	LatestAuditSeq(ctx context.Context) (uint64, error)
	// PruneAudit deletes entries with At before the given time and reports
	// how many. Seq numbers are never reused.
	PruneAudit(ctx context.Context, before time.Time) (int, error)

	// Reverse lookups. Both return only rows whose Item is exactly the
	// given name (no hierarchy expansion), ordered by CreatedAt then ID,
	// and an empty slice for an unknown item.
	AssignmentsByItem(ctx context.Context, item string) ([]Assignment, error)
	DelegationsByItem(ctx context.Context, item string) ([]Delegation, error)
}
