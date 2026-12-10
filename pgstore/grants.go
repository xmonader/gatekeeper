package pgstore

import (
	"context"
	"database/sql"
	"fmt"

	gk "github.com/xmonader/gatekeeper"
)

// Assignments

const asgCols = "id, subject, item, domain, not_before, not_after, rule, delegable, deny, created_at"

func scanAssignment(r scanner) (gk.Assignment, error) {
	var a gk.Assignment
	var nb, na, c nullTime
	if err := r.Scan(&a.ID, &a.Subject, &a.Item, &a.Domain, &nb, &na, &a.Rule, &a.Delegable, &a.Deny, &c); err != nil {
		return gk.Assignment{}, err
	}
	a.NotBefore, a.NotAfter, a.CreatedAt = nb.T, na.T, c.T
	return a, nil
}

func (s *Store) CreateAssignment(ctx context.Context, a gk.Assignment) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO assignments ("+asgCols+") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
			a.ID, a.Subject, a.Item, a.Domain, encTime(a.NotBefore), encTime(a.NotAfter), a.Rule, a.Delegable, a.Deny, encTime(a.CreatedAt))
		if err != nil {
			return fmt.Errorf("assignment %q of %q: %w", a.ID, a.Item, mapErr(err))
		}
		return audit(ctx, tx, gk.AuditAssignmentCreate, a.Subject, a.Item, a.Domain, a)
	})
}

func (s *Store) GetAssignment(ctx context.Context, id string) (gk.Assignment, error) {
	return one(ctx, s.db, scanAssignment, fmt.Sprintf("assignment %q", id),
		"SELECT "+asgCols+" FROM assignments WHERE id = $1", id)
}

func (s *Store) DeleteAssignment(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		a, err := one(ctx, tx, scanAssignment, fmt.Sprintf("assignment %q", id),
			"DELETE FROM assignments WHERE id = $1 RETURNING "+asgCols, id)
		if err != nil {
			return err
		}
		return audit(ctx, tx, gk.AuditAssignmentDelete, a.Subject, a.Item, a.Domain, a)
	})
}

func (s *Store) AssignmentsBySubject(ctx context.Context, subject string) ([]gk.Assignment, error) {
	return collect(ctx, s.db, scanAssignment,
		"SELECT "+asgCols+" FROM assignments WHERE subject = $1 ORDER BY created_at NULLS FIRST, id", subject)
}

func (s *Store) ListAssignments(ctx context.Context) ([]gk.Assignment, error) {
	return collect(ctx, s.db, scanAssignment, "SELECT "+asgCols+" FROM assignments ORDER BY created_at NULLS FIRST, id")
}

func (s *Store) AssignmentsByItem(ctx context.Context, item string) ([]gk.Assignment, error) {
	return collect(ctx, s.db, scanAssignment,
		"SELECT "+asgCols+" FROM assignments WHERE item = $1 ORDER BY created_at NULLS FIRST, id", item)
}

// Delegations

const delCols = "id, delegator, delegate, item, domain, not_before, not_after, redelegable, created_at"

func scanDelegation(r scanner) (gk.Delegation, error) {
	var d gk.Delegation
	var nb, na, c nullTime
	if err := r.Scan(&d.ID, &d.Delegator, &d.Delegate, &d.Item, &d.Domain, &nb, &na, &d.Redelegable, &c); err != nil {
		return gk.Delegation{}, err
	}
	d.NotBefore, d.NotAfter, d.CreatedAt = nb.T, na.T, c.T
	return d, nil
}

func (s *Store) CreateDelegation(ctx context.Context, d gk.Delegation) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO delegations ("+delCols+") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
			d.ID, d.Delegator, d.Delegate, d.Item, d.Domain, encTime(d.NotBefore), encTime(d.NotAfter), d.Redelegable, encTime(d.CreatedAt))
		if err != nil {
			return fmt.Errorf("delegation %q of %q: %w", d.ID, d.Item, mapErr(err))
		}
		return audit(ctx, tx, gk.AuditDelegationCreate, d.Delegate, d.Item, d.Domain, d)
	})
}

func (s *Store) GetDelegation(ctx context.Context, id string) (gk.Delegation, error) {
	return one(ctx, s.db, scanDelegation, fmt.Sprintf("delegation %q", id),
		"SELECT "+delCols+" FROM delegations WHERE id = $1", id)
}

func (s *Store) DeleteDelegation(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		d, err := one(ctx, tx, scanDelegation, fmt.Sprintf("delegation %q", id),
			"DELETE FROM delegations WHERE id = $1 RETURNING "+delCols, id)
		if err != nil {
			return err
		}
		return audit(ctx, tx, gk.AuditDelegationDelete, d.Delegate, d.Item, d.Domain, d)
	})
}

func (s *Store) DelegationsTo(ctx context.Context, delegate string) ([]gk.Delegation, error) {
	return collect(ctx, s.db, scanDelegation,
		"SELECT "+delCols+" FROM delegations WHERE delegate = $1 ORDER BY created_at NULLS FIRST, id", delegate)
}

func (s *Store) DelegationsFrom(ctx context.Context, delegator string) ([]gk.Delegation, error) {
	return collect(ctx, s.db, scanDelegation,
		"SELECT "+delCols+" FROM delegations WHERE delegator = $1 ORDER BY created_at NULLS FIRST, id", delegator)
}

func (s *Store) ListDelegations(ctx context.Context) ([]gk.Delegation, error) {
	return collect(ctx, s.db, scanDelegation, "SELECT "+delCols+" FROM delegations ORDER BY created_at NULLS FIRST, id")
}

func (s *Store) DelegationsByItem(ctx context.Context, item string) ([]gk.Delegation, error) {
	return collect(ctx, s.db, scanDelegation,
		"SELECT "+delCols+" FROM delegations WHERE item = $1 ORDER BY created_at NULLS FIRST, id", item)
}
