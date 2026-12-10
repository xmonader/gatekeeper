package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	gk "github.com/xmonader/gatekeeper"
)

const reqCols = "id, requester, permission, domain, params_digest, status, created_at, expires_at, closed_at"

func scanRequest(r scanner) (gk.ApprovalRequest, error) {
	var a gk.ApprovalRequest
	var c, e, cl nullTime
	if err := r.Scan(&a.ID, &a.Requester, &a.Permission, &a.Domain, &a.ParamsDigest, &a.Status, &c, &e, &cl); err != nil {
		return gk.ApprovalRequest{}, err
	}
	a.CreatedAt, a.ExpiresAt, a.ClosedAt = c.T, e.T, cl.T
	return a, nil
}

func (s *Store) CreateApprovalRequest(ctx context.Context, r gk.ApprovalRequest) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO approval_requests ("+reqCols+") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
			r.ID, r.Requester, r.Permission, r.Domain, r.ParamsDigest, r.Status, encTime(r.CreatedAt), encTime(r.ExpiresAt), encTime(r.ClosedAt))
		if err != nil {
			return fmt.Errorf("approval request %q: %w", r.ID, mapErr(err))
		}
		return audit(ctx, tx, gk.AuditApprovalRequest, r.Requester, r.Permission, r.Domain, r)
	})
}

func getRequest(ctx context.Context, q querier, id string) (gk.ApprovalRequest, error) {
	return one(ctx, q, scanRequest, fmt.Sprintf("approval request %q", id),
		"SELECT "+reqCols+" FROM approval_requests WHERE id = $1", id)
}

func (s *Store) GetApprovalRequest(ctx context.Context, id string) (gk.ApprovalRequest, error) {
	return getRequest(ctx, s.db, id)
}

func (s *Store) AddVote(ctx context.Context, v gk.Vote) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		req, err := getRequest(ctx, tx, v.RequestID)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO approval_votes (request_id, approver, approve, comment, at) VALUES ($1, $2, $3, $4, $5)",
			v.RequestID, v.Approver, v.Approve, v.Comment, encTime(v.At))
		if err != nil {
			return fmt.Errorf("vote by %q on %q: %w", v.Approver, v.RequestID, mapErr(err))
		}
		return audit(ctx, tx, gk.AuditApprovalVote, v.Approver, req.Permission, req.Domain,
			gk.VoteDetail{Vote: v, Permission: req.Permission})
	})
}

func scanVote(r scanner) (gk.Vote, error) {
	var v gk.Vote
	var at nullTime
	if err := r.Scan(&v.RequestID, &v.Approver, &v.Approve, &v.Comment, &at); err != nil {
		return gk.Vote{}, err
	}
	v.At = at.T
	return v, nil
}

func (s *Store) Votes(ctx context.Context, requestID string) ([]gk.Vote, error) {
	return collect(ctx, s.db, scanVote,
		"SELECT request_id, approver, approve, comment, at FROM approval_votes WHERE request_id = $1 ORDER BY at NULLS FIRST, approver", requestID)
}

// TransitionApprovalRequest is a conditional UPDATE ... WHERE status = from.
// Under concurrency the losers block on the winner's row lock, re-evaluate
// the condition after it commits, match no row and get ErrConflict, so
// exactly one caller wins.
func (s *Store) TransitionApprovalRequest(ctx context.Context, id string, from, to gk.ApprovalStatus, closedAt time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var requester, permission, domain string
		err := tx.QueryRowContext(ctx,
			"UPDATE approval_requests SET status = $1, closed_at = $2 WHERE id = $3 AND status = $4 RETURNING requester, permission, domain",
			to, encTime(closedAt), id, from).Scan(&requester, &permission, &domain)
		if errors.Is(err, sql.ErrNoRows) {
			req, gerr := getRequest(ctx, tx, id)
			if gerr != nil {
				return gerr // ErrNotFound when the request does not exist
			}
			return fmt.Errorf("approval request %q is %s, not %s: %w", id, req.Status, from, gk.ErrConflict)
		}
		if err != nil {
			return fmt.Errorf("approval request %q: %w", id, mapErr(err))
		}
		return audit(ctx, tx, gk.TransitionAction(to), requester, permission, domain,
			gk.TransitionDetail{RequestID: id, From: from.String(), To: to.String(), ClosedAt: closedAt})
	})
}
