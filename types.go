package gatekeeper

import (
	"fmt"
	"strings"
	"time"
)

// GlobalDomain is the empty domain. A grant in the global domain applies in
// every domain; a grant in a named domain applies only there.
const GlobalDomain = ""

const maxNameLen = 255

// ItemType distinguishes roles from permissions.
type ItemType uint8

const (
	RoleType ItemType = iota + 1
	PermissionType
)

func (t ItemType) String() string {
	switch t {
	case RoleType:
		return "role"
	case PermissionType:
		return "permission"
	default:
		return fmt.Sprintf("ItemType(%d)", uint8(t))
	}
}

// Valid reports whether t is a known item type.
func (t ItemType) Valid() bool { return t == RoleType || t == PermissionType }

// Item is a role or a permission. Items form a directed acyclic graph:
// a parent grants everything its children grant.
type Item struct {
	Name        string
	Type        ItemType
	Description string
	// Rule names a registered RuleFunc that must pass whenever an access
	// check traverses this item. Empty means no rule.
	Rule string
	// Approval, when set on a permission, makes checks for it return
	// NeedsApproval until enough approvers sign off on the specific request.
	Approval  *ApprovalPolicy
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Window is a half-open validity interval [NotBefore, NotAfter).
// A zero bound is unbounded on that side.
type Window struct {
	NotBefore time.Time
	NotAfter  time.Time
}

// Contains reports whether t falls inside the window.
func (w Window) Contains(t time.Time) bool {
	if !w.NotBefore.IsZero() && t.Before(w.NotBefore) {
		return false
	}
	if !w.NotAfter.IsZero() && !t.Before(w.NotAfter) {
		return false
	}
	return true
}

// Valid reports whether the window is non-empty and both bounds fall in
// years 1 through 9999, the range every store must represent exactly.
func (w Window) Valid() bool {
	if !storableTime(w.NotBefore) || !storableTime(w.NotAfter) {
		return false
	}
	return w.NotBefore.IsZero() || w.NotAfter.IsZero() || w.NotBefore.Before(w.NotAfter)
}

func storableTime(t time.Time) bool {
	if t.IsZero() {
		return true
	}
	y := t.UTC().Year()
	return y >= 1 && y <= 9999
}

// Assignment grants an item to a subject in a domain, optionally limited in
// time and guarded by a rule. With Deny set it withholds instead.
type Assignment struct {
	ID      string
	Subject string
	Item    string
	Domain  string
	Window
	Rule string
	// Delegable allows the subject to delegate this grant (or any item it
	// contains) to someone else.
	Delegable bool
	// Deny turns the assignment into an explicit denial: the subject must
	// not hold Item, or anything under it, in Domain while the window is
	// open and the rule (if any) passes. A deny beats every allow, direct,
	// delegated or approval-gated, and never grants anything itself. A deny
	// whose rule errors or is unregistered applies (fail closed). Deny
	// assignments cannot be Delegable.
	Deny      bool
	CreatedAt time.Time
}

// Delegation passes an item the delegator holds on to a delegate. It is
// evaluated live: the delegate holds the item only while the delegator
// still holds it through a delegable grant, so revoking the delegator
// revokes the whole chain below them at the same instant. Delegation rows
// are not deleted when the delegator loses access; if the delegator regains
// a delegable grant while the delegation's window is still open, the
// delegation takes effect again. Revoke delegations explicitly when that is
// not wanted.
type Delegation struct {
	ID        string
	Delegator string
	Delegate  string
	Item      string
	Domain    string
	Window
	// Redelegable allows the delegate to pass the item further down.
	Redelegable bool
	CreatedAt   time.Time
}

// ApprovalPolicy requires Required distinct approvers holding
// ApproverPermission (in the request's domain) to approve a request before
// the protected permission may be exercised.
type ApprovalPolicy struct {
	Required           int
	ApproverPermission string
	// TTL bounds how long a request may collect votes.
	TTL time.Duration
	// AllowDelegatedApprovers lets subjects whose approver permission comes
	// from a delegation vote. Votes always count once per root grantor, so
	// a delegator and their delegates together count as one approver.
	AllowDelegatedApprovers bool
	// Veto makes a single rejection from an eligible approver reject the
	// whole request.
	Veto bool
}

func (p ApprovalPolicy) validate() error {
	if p.Required < 1 {
		return fmt.Errorf("%w: approval policy needs Required >= 1", ErrInvalid)
	}
	if err := validateName("approver permission", p.ApproverPermission); err != nil {
		return err
	}
	if p.TTL <= 0 {
		return fmt.Errorf("%w: approval policy needs a positive TTL", ErrInvalid)
	}
	return nil
}

// ApprovalStatus is the lifecycle state of an approval request.
type ApprovalStatus uint8

const (
	ApprovalPending ApprovalStatus = iota + 1
	ApprovalConsumed
	ApprovalRejected
)

func (s ApprovalStatus) String() string {
	switch s {
	case ApprovalPending:
		return "pending"
	case ApprovalConsumed:
		return "consumed"
	case ApprovalRejected:
		return "rejected"
	default:
		return fmt.Sprintf("ApprovalStatus(%d)", uint8(s))
	}
}

// ApprovalRequest asks for approval to exercise Permission once, with
// parameters whose canonical digest is ParamsDigest.
type ApprovalRequest struct {
	ID           string
	Requester    string
	Permission   string
	Domain       string
	ParamsDigest string
	Status       ApprovalStatus
	CreatedAt    time.Time
	ExpiresAt    time.Time
	// ClosedAt is when the request was consumed or rejected.
	ClosedAt time.Time
}

// Vote is one approver's decision on an approval request.
type Vote struct {
	RequestID string
	Approver  string
	Approve   bool
	Comment   string
	At        time.Time
}

func validateName(kind, s string) error {
	if s == "" {
		return fmt.Errorf("%w: %s is empty", ErrInvalid, kind)
	}
	if len(s) > maxNameLen {
		return fmt.Errorf("%w: %s longer than %d bytes", ErrInvalid, kind, maxNameLen)
	}
	if strings.TrimSpace(s) != s {
		return fmt.Errorf("%w: %s %q has surrounding whitespace", ErrInvalid, kind, s)
	}
	return nil
}

func validateDomain(d string) error {
	if d == GlobalDomain {
		return nil
	}
	return validateName("domain", d)
}

// domainCovers reports whether a grant in grantDomain applies to a request
// in reqDomain.
func domainCovers(grantDomain, reqDomain string) bool {
	return grantDomain == GlobalDomain || grantDomain == reqDomain
}
