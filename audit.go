package gatekeeper

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// AuditAction names the kind of state change an AuditEntry records.
type AuditAction string

const (
	AuditItemCreate       AuditAction = "item.create"
	AuditItemUpdate       AuditAction = "item.update"
	AuditItemDelete       AuditAction = "item.delete"
	AuditEdgeAdd          AuditAction = "edge.add"
	AuditEdgeRemove       AuditAction = "edge.remove"
	AuditAssignmentCreate AuditAction = "assignment.create"
	AuditAssignmentDelete AuditAction = "assignment.delete"
	AuditDelegationCreate AuditAction = "delegation.create"
	AuditDelegationDelete AuditAction = "delegation.delete"
	AuditApprovalRequest  AuditAction = "approval.request"
	AuditApprovalVote     AuditAction = "approval.vote"
	AuditApprovalConsume  AuditAction = "approval.consume"
	AuditApprovalReject   AuditAction = "approval.reject"
	// AuditApprovalTransition covers any other status change.
	AuditApprovalTransition AuditAction = "approval.transition"
)

// TransitionAction maps the status an approval request moves to onto the
// audit action recorded for it.
func TransitionAction(to ApprovalStatus) AuditAction {
	switch to {
	case ApprovalConsumed:
		return AuditApprovalConsume
	case ApprovalRejected:
		return AuditApprovalReject
	default:
		return AuditApprovalTransition
	}
}

// MaxAuditLimit is the largest page ListAudit returns. A zero, negative or
// larger AuditFilter.Limit is clamped to it; page with AfterSeq.
const MaxAuditLimit = 1000

// AuditEntry records one state change. Entries are written by the Store in
// the same transaction as the change, so a failed change leaves no entry and
// a successful one always has exactly one.
//
// Which fields identify what changed:
//
//	item.*                   Item is the item name
//	edge.*                   Item is the parent; Detail names both ends
//	assignment.*             Subject is the holder, Item the granted item
//	delegation.*             Subject is the delegate, Item the delegated item
//	approval.request         Subject is the requester, Item the permission
//	approval.vote            Subject is the approver, Item the permission
//	approval.consume/reject  Subject is the requester, Item the permission
type AuditEntry struct {
	// Seq is assigned by the store, strictly increasing and never reused,
	// even after PruneAudit.
	Seq     uint64
	At      time.Time
	Actor   string // who made the change; "" when the caller did not say
	Action  AuditAction
	Subject string
	Item    string
	Domain  string
	// Detail is JSON describing the change: the created or deleted record,
	// before and after for updates, and cascade counts for item deletes.
	Detail json.RawMessage
}

// AuditFilter selects audit entries. Zero fields match everything.
type AuditFilter struct {
	AfterSeq uint64      // only entries with Seq > AfterSeq
	Subject  string      // exact match
	Item     string      // exact match
	Action   AuditAction // exact match
	Since    time.Time   // At >= Since
	Until    time.Time   // At < Until
	Limit    int         // page size, clamped to [1, MaxAuditLimit]
}

// ClampedLimit returns the page size to apply for the filter.
func (f AuditFilter) ClampedLimit() int {
	if f.Limit <= 0 || f.Limit > MaxAuditLimit {
		return MaxAuditLimit
	}
	return f.Limit
}

// Matches reports whether e passes every non-zero criterion of f except
// Limit. Store implementations that filter in memory use it.
func (f AuditFilter) Matches(e AuditEntry) bool {
	switch {
	case e.Seq <= f.AfterSeq,
		f.Subject != "" && e.Subject != f.Subject,
		f.Item != "" && e.Item != f.Item,
		f.Action != "" && e.Action != f.Action,
		!f.Since.IsZero() && e.At.Before(f.Since),
		!f.Until.IsZero() && !e.At.Before(f.Until):
		return false
	}
	return true
}

// AuditInfo is the audit metadata carried on a context.
type AuditInfo struct {
	Actor string
	// At is the time the Manager stamped on the operation. Zero means the
	// store should use the current time.
	At time.Time
}

type auditKey struct{}

// WithActor returns a context that attributes changes made through the
// Manager to actor (a user ID, service name, ...). Without it the audit
// entry records an empty actor.
func WithActor(ctx context.Context, actor string) context.Context {
	info := AuditInfoFromContext(ctx)
	info.Actor = actor
	return context.WithValue(ctx, auditKey{}, info)
}

// withAuditTime stamps the Manager clock time, keeping any actor.
func withAuditTime(ctx context.Context, at time.Time) context.Context {
	info := AuditInfoFromContext(ctx)
	info.At = at
	return context.WithValue(ctx, auditKey{}, info)
}

// AuditInfoFromContext returns the audit metadata on ctx. It is for Store
// implementations; applications use WithActor.
func AuditInfoFromContext(ctx context.Context) AuditInfo {
	info, _ := ctx.Value(auditKey{}).(AuditInfo)
	return info
}

// NewAuditEntry builds the entry a Store writes for a mutation, taking the
// actor and time from ctx (falling back to the current UTC time) and
// encoding detail as JSON. Seq is left for the store to assign. It fails if
// detail cannot be encoded, in which case the store must abort the mutation.
func NewAuditEntry(ctx context.Context, action AuditAction, subject, item, domain string, detail any) (AuditEntry, error) {
	info := AuditInfoFromContext(ctx)
	at := info.At
	if at.IsZero() {
		at = time.Now()
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("audit %s detail: %w", action, err)
	}
	return AuditEntry{At: at.UTC().Round(0), Actor: info.Actor, Action: action,
		Subject: subject, Item: item, Domain: domain, Detail: b}, nil
}

// Detail payloads. They are what AuditEntry.Detail decodes to.

// CascadeCounts counts the rows removed along with a deleted item.
type CascadeCounts struct {
	Edges            int `json:"edges"`
	Assignments      int `json:"assignments"`
	Delegations      int `json:"delegations"`
	ApprovalRequests int `json:"approval_requests"`
}

// ItemDeleteDetail is the Detail of item.delete.
type ItemDeleteDetail struct {
	Item     Item          `json:"item"`
	Cascaded CascadeCounts `json:"cascaded"`
}

// ItemUpdateDetail is the Detail of item.update.
type ItemUpdateDetail struct {
	Before Item `json:"before"`
	After  Item `json:"after"`
}

// EdgeDetail is the Detail of edge.add and edge.remove.
type EdgeDetail struct {
	Parent string `json:"parent"`
	Child  string `json:"child"`
}

// VoteDetail is the Detail of approval.vote.
type VoteDetail struct {
	Vote       Vote   `json:"vote"`
	Permission string `json:"permission"`
}

// TransitionDetail is the Detail of approval.consume and approval.reject.
type TransitionDetail struct {
	RequestID string    `json:"request_id"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	ClosedAt  time.Time `json:"closed_at"`
}
