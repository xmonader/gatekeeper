// Package sqlitestore is a gatekeeper.Store backed by SQLite, using the
// pure-Go modernc.org/sqlite driver (no cgo).
package sqlitestore

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"time"

	gk "github.com/xmonader/gatekeeper"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

//go:embed schema.sql
var schemaV1 string

//go:embed audit.sql
var auditV2 string

//go:embed deny.sql
var migrationDeny string

//go:embed lookup.sql
var migrationLookup string

// migrations[i] upgrades the schema from user_version i to i+1.
var migrations = []string{schemaV1, auditV2, migrationDeny, migrationLookup}

// Store is safe for concurrent use.
type Store struct {
	db *sql.DB
}

var _ gk.Store = (*Store)(nil)

// Memory is the path that opens a private in-memory database.
const Memory = ":memory:"

// Open opens (creating if needed) the database at path and migrates it.
// Pass Memory for a private in-memory database that lives until Close.
// Foreign keys, a 5s busy timeout and immediate write transactions are
// always enabled; file databases also use WAL journaling.
func Open(path string) (*Store, error) {
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Set("_txlock", "immediate")
	var dsn string
	if path == Memory {
		dsn = "file::memory:?" + q.Encode()
	} else {
		q.Add("_pragma", "journal_mode(WAL)")
		dsn = "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + q.Encode()
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: open %q: %w", path, err)
	}
	if path == Memory {
		// Every connection to :memory: is a separate database; pin to one.
		db.SetMaxOpenConns(1)
	}
	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
			return fmt.Errorf("sqlitestore: read schema version: %w", err)
		}
		if v > len(migrations) {
			return fmt.Errorf("sqlitestore: database schema version %d is newer than supported %d", v, len(migrations))
		}
		for ; v < len(migrations); v++ {
			if _, err := tx.ExecContext(ctx, migrations[v]); err != nil {
				return fmt.Errorf("sqlitestore: migrate to v%d: %w", v+1, err)
			}
		}
		_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", v))
		return err
	})
}

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlitestore: begin: %w", mapErr(err))
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlitestore: commit: %w", mapErr(err))
	}
	return nil
}

// mapErr translates constraint violations into gatekeeper sentinels while
// keeping the driver error in the chain.
func mapErr(err error) error {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return err
	}
	switch se.Code() {
	case sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY, sqlite3.SQLITE_CONSTRAINT_UNIQUE:
		return fmt.Errorf("%w: %w", gk.ErrExists, err)
	case sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
		return fmt.Errorf("%w: %w", gk.ErrNotFound, err)
	case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_BUSY_SNAPSHOT, sqlite3.SQLITE_LOCKED:
		return fmt.Errorf("%w: %w", gk.ErrConflict, err)
	}
	return err
}

// timeLayout is fixed-width, so stored values sort chronologically as text
// and cover years 1-9999 at nanosecond precision (int64 Unix nanoseconds
// overflow after 2262).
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
		return fmt.Errorf("sqlitestore: unexpected time column type %T", v)
	}
}

func (n *nullTime) parse(s string) error {
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		return fmt.Errorf("sqlitestore: corrupt timestamp %q: %w", s, err)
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
		return nil, fmt.Errorf("sqlitestore: corrupt approval policy: %w", err)
	}
	return &gk.ApprovalPolicy{Required: j.Required, ApproverPermission: j.ApproverPermission,
		TTL: time.Duration(j.TTLNanos), AllowDelegatedApprovers: j.AllowDelegatedApprovers, Veto: j.Veto}, nil
}

type scanner interface{ Scan(dest ...any) error }

// rowQuerier is satisfied by *sql.DB and *sql.Tx.
type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// collect runs a query and scans every row with scan.
func collect[T any](ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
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
	return out, rows.Err()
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

// Items

const itemCols = "name, type, description, rule, approval, created_at, updated_at"

func scanItem(r scanner) (gk.Item, error) {
	var it gk.Item
	var pol sql.NullString
	var c, u nullTime
	if err := r.Scan(&it.Name, &it.Type, &it.Description, &it.Rule, &pol, &c, &u); err != nil {
		return gk.Item{}, err
	}
	p, err := decPolicy(pol)
	if err != nil {
		return gk.Item{}, err
	}
	it.Approval, it.CreatedAt, it.UpdatedAt = p, c.T, u.T
	return it, nil
}

func (s *Store) CreateItem(ctx context.Context, it gk.Item) error {
	pol, err := encPolicy(it.Approval)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO items ("+itemCols+") VALUES (?, ?, ?, ?, ?, ?, ?)",
			it.Name, it.Type, it.Description, it.Rule, pol, encTime(it.CreatedAt), encTime(it.UpdatedAt))
		if err != nil {
			return fmt.Errorf("item %q: %w", it.Name, mapErr(err))
		}
		return audit(ctx, tx, gk.AuditItemCreate, "", it.Name, "", it)
	})
}

// getItem reads an item through q, which may be the database or a transaction.
func getItem(ctx context.Context, q rowQuerier, name string) (gk.Item, error) {
	it, err := scanItem(q.QueryRowContext(ctx, "SELECT "+itemCols+" FROM items WHERE name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return gk.Item{}, fmt.Errorf("item %q: %w", name, gk.ErrNotFound)
	}
	return it, mapErr(err)
}

func (s *Store) UpdateItem(ctx context.Context, it gk.Item) error {
	pol, err := encPolicy(it.Approval)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		before, err := getItem(ctx, tx, it.Name)
		if err != nil {
			return err
		}
		var hasChildren bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM item_children WHERE parent = ?)", it.Name).Scan(&hasChildren); err != nil {
			return mapErr(err)
		}
		if err := gk.ValidateItemUpdate(before, it, hasChildren); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			"UPDATE items SET type = ?, description = ?, rule = ?, approval = ?, created_at = ?, updated_at = ? WHERE name = ?",
			it.Type, it.Description, it.Rule, pol, encTime(it.CreatedAt), encTime(it.UpdatedAt), it.Name)
		if err := requireAffected(res, err, fmt.Sprintf("item %q", it.Name)); err != nil {
			return err
		}
		return audit(ctx, tx, gk.AuditItemUpdate, "", it.Name, "", gk.ItemUpdateDetail{Before: before, After: it})
	})
}

func (s *Store) GetItem(ctx context.Context, name string) (gk.Item, error) {
	return getItem(ctx, s.db, name)
}

func (s *Store) DeleteItem(ctx context.Context, name string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		it, err := getItem(ctx, tx, name)
		if err != nil {
			return err
		}
		var c gk.CascadeCounts
		counts := []struct {
			dst   *int
			query string
			args  []any
		}{
			{&c.Edges, "SELECT COUNT(*) FROM item_children WHERE parent = ? OR child = ?", []any{name, name}},
			{&c.Assignments, "SELECT COUNT(*) FROM assignments WHERE item = ?", []any{name}},
			{&c.Delegations, "SELECT COUNT(*) FROM delegations WHERE item = ?", []any{name}},
			{&c.ApprovalRequests, "SELECT COUNT(*) FROM approval_requests WHERE permission = ?", []any{name}},
		}
		for _, q := range counts {
			if err := tx.QueryRowContext(ctx, q.query, q.args...).Scan(q.dst); err != nil {
				return mapErr(err)
			}
		}
		res, err := tx.ExecContext(ctx, "DELETE FROM items WHERE name = ?", name)
		if err := requireAffected(res, err, fmt.Sprintf("item %q", name)); err != nil {
			return err
		}
		return audit(ctx, tx, gk.AuditItemDelete, "", name, "", gk.ItemDeleteDetail{Item: it, Cascaded: c})
	})
}

func (s *Store) ListItems(ctx context.Context) ([]gk.Item, error) {
	return collect(ctx, s.db, scanItem, "SELECT "+itemCols+" FROM items ORDER BY name")
}

// Hierarchy

func scanString(r scanner) (string, error) {
	var v string
	err := r.Scan(&v)
	return v, err
}

func (s *Store) AddChild(ctx context.Context, parent, child string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		p, err := getItem(ctx, tx, parent)
		if err != nil {
			return err
		}
		c, err := getItem(ctx, tx, child)
		if err != nil {
			return err
		}
		if err := gk.ValidateEdge(p, c); err != nil {
			return err
		}
		// parent reachable from child (or equal) means the edge closes a loop.
		var cyc int
		err = tx.QueryRowContext(ctx, `
			WITH RECURSIVE down(n) AS (
				SELECT ?
				UNION
				SELECT c.child FROM item_children c JOIN down ON c.parent = down.n
			)
			SELECT COUNT(*) FROM down WHERE n = ?`, child, parent).Scan(&cyc)
		if err != nil {
			return mapErr(err)
		}
		if cyc > 0 {
			return fmt.Errorf("edge %q -> %q: %w", parent, child, gk.ErrCycle)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO item_children (parent, child) VALUES (?, ?)", parent, child); err != nil {
			return fmt.Errorf("edge %q -> %q: %w", parent, child, mapErr(err))
		}
		return audit(ctx, tx, gk.AuditEdgeAdd, "", parent, "", gk.EdgeDetail{Parent: parent, Child: child})
	})
}

func (s *Store) RemoveChild(ctx context.Context, parent, child string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM item_children WHERE parent = ? AND child = ?", parent, child)
		if err := requireAffected(res, err, fmt.Sprintf("edge %q -> %q", parent, child)); err != nil {
			return err
		}
		return audit(ctx, tx, gk.AuditEdgeRemove, "", parent, "", gk.EdgeDetail{Parent: parent, Child: child})
	})
}

func (s *Store) Children(ctx context.Context, name string) ([]string, error) {
	return collect(ctx, s.db, scanString, "SELECT child FROM item_children WHERE parent = ? ORDER BY child", name)
}

func (s *Store) Parents(ctx context.Context, name string) ([]string, error) {
	return collect(ctx, s.db, scanString, "SELECT parent FROM item_children WHERE child = ? ORDER BY parent", name)
}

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
		_, err := tx.ExecContext(ctx, "INSERT INTO assignments ("+asgCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			a.ID, a.Subject, a.Item, a.Domain, encTime(a.NotBefore), encTime(a.NotAfter), a.Rule, a.Delegable, a.Deny, encTime(a.CreatedAt))
		if err != nil {
			return fmt.Errorf("assignment %q of %q: %w", a.ID, a.Item, mapErr(err))
		}
		return audit(ctx, tx, gk.AuditAssignmentCreate, a.Subject, a.Item, a.Domain, a)
	})
}

func (s *Store) GetAssignment(ctx context.Context, id string) (gk.Assignment, error) {
	return getAssignment(ctx, s.db, id)
}

func getAssignment(ctx context.Context, q rowQuerier, id string) (gk.Assignment, error) {
	a, err := scanAssignment(q.QueryRowContext(ctx, "SELECT "+asgCols+" FROM assignments WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return gk.Assignment{}, fmt.Errorf("assignment %q: %w", id, gk.ErrNotFound)
	}
	return a, mapErr(err)
}

func (s *Store) DeleteAssignment(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		a, err := getAssignment(ctx, tx, id)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, "DELETE FROM assignments WHERE id = ?", id)
		if err := requireAffected(res, err, fmt.Sprintf("assignment %q", id)); err != nil {
			return err
		}
		return audit(ctx, tx, gk.AuditAssignmentDelete, a.Subject, a.Item, a.Domain, a)
	})
}

func (s *Store) AssignmentsBySubject(ctx context.Context, subject string) ([]gk.Assignment, error) {
	return collect(ctx, s.db, scanAssignment,
		"SELECT "+asgCols+" FROM assignments WHERE subject = ? ORDER BY created_at, id", subject)
}

func (s *Store) ListAssignments(ctx context.Context) ([]gk.Assignment, error) {
	return collect(ctx, s.db, scanAssignment, "SELECT "+asgCols+" FROM assignments ORDER BY created_at, id")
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
		_, err := tx.ExecContext(ctx, "INSERT INTO delegations ("+delCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
			d.ID, d.Delegator, d.Delegate, d.Item, d.Domain, encTime(d.NotBefore), encTime(d.NotAfter), d.Redelegable, encTime(d.CreatedAt))
		if err != nil {
			return fmt.Errorf("delegation %q of %q: %w", d.ID, d.Item, mapErr(err))
		}
		return audit(ctx, tx, gk.AuditDelegationCreate, d.Delegate, d.Item, d.Domain, d)
	})
}

func (s *Store) GetDelegation(ctx context.Context, id string) (gk.Delegation, error) {
	return getDelegation(ctx, s.db, id)
}

func getDelegation(ctx context.Context, q rowQuerier, id string) (gk.Delegation, error) {
	d, err := scanDelegation(q.QueryRowContext(ctx, "SELECT "+delCols+" FROM delegations WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return gk.Delegation{}, fmt.Errorf("delegation %q: %w", id, gk.ErrNotFound)
	}
	return d, mapErr(err)
}

func (s *Store) DeleteDelegation(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		d, err := getDelegation(ctx, tx, id)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, "DELETE FROM delegations WHERE id = ?", id)
		if err := requireAffected(res, err, fmt.Sprintf("delegation %q", id)); err != nil {
			return err
		}
		return audit(ctx, tx, gk.AuditDelegationDelete, d.Delegate, d.Item, d.Domain, d)
	})
}

func (s *Store) DelegationsTo(ctx context.Context, delegate string) ([]gk.Delegation, error) {
	return collect(ctx, s.db, scanDelegation,
		"SELECT "+delCols+" FROM delegations WHERE delegate = ? ORDER BY created_at, id", delegate)
}

func (s *Store) DelegationsFrom(ctx context.Context, delegator string) ([]gk.Delegation, error) {
	return collect(ctx, s.db, scanDelegation,
		"SELECT "+delCols+" FROM delegations WHERE delegator = ? ORDER BY created_at, id", delegator)
}

func (s *Store) ListDelegations(ctx context.Context) ([]gk.Delegation, error) {
	return collect(ctx, s.db, scanDelegation, "SELECT "+delCols+" FROM delegations ORDER BY created_at, id")
}

// Approvals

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
		_, err := tx.ExecContext(ctx, "INSERT INTO approval_requests ("+reqCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
			r.ID, r.Requester, r.Permission, r.Domain, r.ParamsDigest, r.Status, encTime(r.CreatedAt), encTime(r.ExpiresAt), encTime(r.ClosedAt))
		if err != nil {
			return fmt.Errorf("approval request %q: %w", r.ID, mapErr(err))
		}
		return audit(ctx, tx, gk.AuditApprovalRequest, r.Requester, r.Permission, r.Domain, r)
	})
}

func (s *Store) GetApprovalRequest(ctx context.Context, id string) (gk.ApprovalRequest, error) {
	return getRequest(ctx, s.db, id)
}

func getRequest(ctx context.Context, q rowQuerier, id string) (gk.ApprovalRequest, error) {
	r, err := scanRequest(q.QueryRowContext(ctx, "SELECT "+reqCols+" FROM approval_requests WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return gk.ApprovalRequest{}, fmt.Errorf("approval request %q: %w", id, gk.ErrNotFound)
	}
	return r, mapErr(err)
}

func (s *Store) AddVote(ctx context.Context, v gk.Vote) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		req, err := getRequest(ctx, tx, v.RequestID)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO approval_votes (request_id, approver, approve, comment, at) VALUES (?, ?, ?, ?, ?)",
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
		"SELECT request_id, approver, approve, comment, at FROM approval_votes WHERE request_id = ? ORDER BY at, approver", requestID)
}

func (s *Store) TransitionApprovalRequest(ctx context.Context, id string, from, to gk.ApprovalStatus, closedAt time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		req, err := getRequest(ctx, tx, id)
		if err != nil {
			return err
		}
		if req.Status != from {
			return fmt.Errorf("approval request %q is %s, not %s: %w", id, req.Status, from, gk.ErrConflict)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE approval_requests SET status = ?, closed_at = ? WHERE id = ?", to, encTime(closedAt), id); err != nil {
			return mapErr(err)
		}
		return audit(ctx, tx, gk.TransitionAction(to), req.Requester, req.Permission, req.Domain,
			gk.TransitionDetail{RequestID: id, From: from.String(), To: to.String(), ClosedAt: closedAt})
	})
}

// Audit

// audit appends an entry inside tx, so it commits or rolls back with the
// mutation it describes.
func audit(ctx context.Context, tx *sql.Tx, action gk.AuditAction, subject, item, domain string, detail any) error {
	e, err := gk.NewAuditEntry(ctx, action, subject, item, domain, detail)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO audit_log (at, actor, action, subject, item, domain, detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
		encTime(e.At), e.Actor, string(e.Action), e.Subject, e.Item, e.Domain, string(e.Detail))
	if err != nil {
		return fmt.Errorf("sqlitestore: write audit entry %s: %w", action, mapErr(err))
	}
	return nil
}

func scanAudit(r scanner) (gk.AuditEntry, error) {
	var e gk.AuditEntry
	var seq int64
	var at nullTime
	var action, detail string
	if err := r.Scan(&seq, &at, &e.Actor, &action, &e.Subject, &e.Item, &e.Domain, &detail); err != nil {
		return gk.AuditEntry{}, err
	}
	e.Seq, e.At, e.Action, e.Detail = uint64(seq), at.T, gk.AuditAction(action), json.RawMessage(detail)
	return e, nil
}

func (s *Store) ListAudit(ctx context.Context, f gk.AuditFilter) ([]gk.AuditEntry, error) {
	q := "SELECT seq, at, actor, action, subject, item, domain, detail FROM audit_log WHERE seq > ?"
	if f.AfterSeq > math.MaxInt64 {
		return []gk.AuditEntry{}, nil
	}
	args := []any{int64(f.AfterSeq)}
	if f.Subject != "" {
		q += " AND subject = ?"
		args = append(args, f.Subject)
	}
	if f.Item != "" {
		q += " AND item = ?"
		args = append(args, f.Item)
	}
	if f.Action != "" {
		q += " AND action = ?"
		args = append(args, string(f.Action))
	}
	if !f.Since.IsZero() {
		q += " AND at >= ?"
		args = append(args, encTime(f.Since))
	}
	if !f.Until.IsZero() {
		q += " AND at < ?"
		args = append(args, encTime(f.Until))
	}
	q += " ORDER BY seq LIMIT ?"
	args = append(args, f.ClampedLimit())
	return collect(ctx, s.db, scanAudit, q, args...)
}

// LatestAuditSeq reads the AUTOINCREMENT high-water mark rather than
// MAX(seq), so it keeps its value after PruneAudit empties the table.
func (s *Store) LatestAuditSeq(ctx context.Context) (uint64, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx, "SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'").Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("sqlitestore: latest audit seq: %w", mapErr(err))
	}
	return uint64(seq), nil
}

func (s *Store) PruneAudit(ctx context.Context, before time.Time) (int, error) {
	if before.IsZero() {
		return 0, nil
	}
	res, err := s.db.ExecContext(ctx, "DELETE FROM audit_log WHERE at < ?", encTime(before))
	if err != nil {
		return 0, fmt.Errorf("sqlitestore: prune audit: %w", mapErr(err))
	}
	n, err := res.RowsAffected()
	return int(n), err
}

func (s *Store) AssignmentsByItem(ctx context.Context, item string) ([]gk.Assignment, error) {
	return collect(ctx, s.db, scanAssignment,
		"SELECT "+asgCols+" FROM assignments WHERE item = ? ORDER BY created_at, id", item)
}

func (s *Store) DelegationsByItem(ctx context.Context, item string) ([]gk.Delegation, error) {
	return collect(ctx, s.db, scanDelegation,
		"SELECT "+delCols+" FROM delegations WHERE item = ? ORDER BY created_at, id", item)
}
