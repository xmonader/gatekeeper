package gatekeeper

import "errors"

// Sentinel errors. Stores and the Manager wrap these, so match with errors.Is.
var (
	ErrNotFound     = errors.New("gatekeeper: not found")
	ErrExists       = errors.New("gatekeeper: already exists")
	ErrCycle        = errors.New("gatekeeper: hierarchy cycle")
	ErrInvalid      = errors.New("gatekeeper: invalid argument")
	ErrConflict     = errors.New("gatekeeper: concurrent state change")
	ErrUnknownRule  = errors.New("gatekeeper: rule not registered")
	ErrNotDelegable = errors.New("gatekeeper: delegator does not hold a delegable grant")

	ErrApprovalNotRequired   = errors.New("gatekeeper: item does not require approval")
	ErrDenied                = errors.New("gatekeeper: access denied")
	ErrApprovalClosed        = errors.New("gatekeeper: approval request is not pending")
	ErrApprovalExpired       = errors.New("gatekeeper: approval request expired")
	ErrApprovalMismatch      = errors.New("gatekeeper: request does not match approval")
	ErrSelfApproval          = errors.New("gatekeeper: requester cannot approve own request")
	ErrNotApprover           = errors.New("gatekeeper: subject is not an eligible approver")
	ErrApprovalRejected      = errors.New("gatekeeper: approval request was rejected")
	ErrInsufficientApprovals = errors.New("gatekeeper: not enough valid approvals")
)
