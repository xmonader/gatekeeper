package pgstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	gk "github.com/xmonader/gatekeeper"
)

// timeLayout is fixed-width, so stored values sort chronologically as text
// and cover years 1-9999 at nanosecond precision. timestamptz would round
// to microseconds.
const timeLayout = "2006-01-02T15:04:05.000000000Z"

func encTime(t time.Time) sql.NullString {
	if t.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: t.UTC().Format(timeLayout), Valid: true}
}

// nullTime scans a stored timestamp.
type nullTime struct{ T time.Time }

func (n *nullTime) Scan(v any) error {
	switch x := v.(type) {
	case nil:
		n.T = time.Time{}
		return nil
	case string:
		return n.parse(x)
	case []byte:
		return n.parse(string(x))
	default:
		return fmt.Errorf("pgstore: unexpected time column type %T", v)
	}
}

func (n *nullTime) parse(s string) error {
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		return fmt.Errorf("pgstore: corrupt timestamp %q: %w", s, err)
	}
	n.T = t
	return nil
}

// policyJSON is the stored form of ApprovalPolicy, decoupled from Go names.
type policyJSON struct {
	Required                int    `json:"required"`
	ApproverPermission      string `json:"approver_permission"`
	TTLNanos                int64  `json:"ttl_ns"`
	AllowDelegatedApprovers bool   `json:"allow_delegated_approvers"`
	Veto                    bool   `json:"veto"`
}

func encPolicy(p *gk.ApprovalPolicy) (sql.NullString, error) {
	if p == nil {
		return sql.NullString{}, nil
	}
	b, err := json.Marshal(policyJSON{p.Required, p.ApproverPermission, int64(p.TTL), p.AllowDelegatedApprovers, p.Veto})
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: string(b), Valid: true}, nil
}

func decPolicy(s sql.NullString) (*gk.ApprovalPolicy, error) {
	if !s.Valid {
		return nil, nil
	}
	var j policyJSON
	if err := json.Unmarshal([]byte(s.String), &j); err != nil {
		return nil, fmt.Errorf("pgstore: corrupt approval policy: %w", err)
	}
	return &gk.ApprovalPolicy{Required: j.Required, ApproverPermission: j.ApproverPermission,
		TTL: time.Duration(j.TTLNanos), AllowDelegatedApprovers: j.AllowDelegatedApprovers, Veto: j.Veto}, nil
}

type scanner interface{ Scan(dest ...any) error }

// querier is satisfied by *sql.DB and *sql.Tx.
type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// collect runs a query and scans every row with scan.
func collect[T any](ctx context.Context, q querier, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	return out, nil
}

// one runs a query expected to return a single row, reporting no rows as
// ErrNotFound described by what.
func one[T any](ctx context.Context, q querier, scan func(scanner) (T, error), what, query string, args ...any) (T, error) {
	v, err := scan(q.QueryRowContext(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		var zero T
		return zero, fmt.Errorf("%s: %w", what, gk.ErrNotFound)
	}
	return v, mapErr(err)
}

// notFoundOr turns sql.ErrNoRows into ErrNotFound described by what and
// translates driver errors otherwise.
func notFoundOr(err error, what string) error {
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%s: %w", what, gk.ErrNotFound)
	}
	return mapErr(err)
}

func requireAffected(res sql.Result, err error, what string) error {
	if err != nil {
		return mapErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%s: %w", what, gk.ErrNotFound)
	}
	return nil
}
