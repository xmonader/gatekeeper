package pgstore

import (
	"context"
	"database/sql"
	"fmt"

	gk "github.com/xmonader/gatekeeper"
)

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
		_, err := tx.ExecContext(ctx, "INSERT INTO items ("+itemCols+") VALUES ($1, $2, $3, $4, $5, $6, $7)",
			it.Name, it.Type, it.Description, it.Rule, pol, encTime(it.CreatedAt), encTime(it.UpdatedAt))
		if err != nil {
			return fmt.Errorf("item %q: %w", it.Name, mapErr(err))
		}
		return audit(ctx, tx, gk.AuditItemCreate, "", it.Name, "", it)
	})
}

// rowLock is the locking clause getItem appends to its query.
type rowLock string

const (
	noLock rowLock = ""
	// lockUpdate conflicts with the foreign-key locks of concurrent inserts
	// referencing the item, so the caller sees a stable row and stable
	// edges and cascade counts.
	lockUpdate rowLock = " FOR UPDATE"
	// lockKeyShare keeps the item from being deleted, and so from being
	// recreated with another type.
	lockKeyShare rowLock = " FOR KEY SHARE"
)

func getItem(ctx context.Context, q querier, name string, lock rowLock) (gk.Item, error) {
	query := "SELECT " + itemCols + " FROM items WHERE name = $1" + string(lock)
	return one(ctx, q, scanItem, fmt.Sprintf("item %q", name), query, name)
}

func (s *Store) UpdateItem(ctx context.Context, it gk.Item) error {
	pol, err := encPolicy(it.Approval)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		before, err := getItem(ctx, tx, it.Name, lockUpdate)
		if err != nil {
			return err
		}
		var hasChildren bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM item_children WHERE parent = $1)", it.Name).Scan(&hasChildren); err != nil {
			return mapErr(err)
		}
		if err := gk.ValidateItemUpdate(before, it, hasChildren); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			"UPDATE items SET type = $1, description = $2, rule = $3, approval = $4, created_at = $5, updated_at = $6 WHERE name = $7",
			it.Type, it.Description, it.Rule, pol, encTime(it.CreatedAt), encTime(it.UpdatedAt), it.Name)
		if err := requireAffected(res, err, fmt.Sprintf("item %q", it.Name)); err != nil {
			return err
		}
		return audit(ctx, tx, gk.AuditItemUpdate, "", it.Name, "", gk.ItemUpdateDetail{Before: before, After: it})
	})
}

func (s *Store) GetItem(ctx context.Context, name string) (gk.Item, error) {
	return getItem(ctx, s.db, name, noLock)
}

func (s *Store) DeleteItem(ctx context.Context, name string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		it, err := getItem(ctx, tx, name, lockUpdate)
		if err != nil {
			return err
		}
		// Each statement deletes and counts the same rows atomically, so
		// concurrent deletes of neighbouring items never both claim an edge.
		var c gk.CascadeCounts
		counts := []struct {
			dst   *int
			query string
		}{
			{&c.Edges, "WITH d AS (DELETE FROM item_children WHERE parent = $1 OR child = $1 RETURNING 1) SELECT COUNT(*) FROM d"},
			{&c.Assignments, "WITH d AS (DELETE FROM assignments WHERE item = $1 RETURNING 1) SELECT COUNT(*) FROM d"},
			{&c.Delegations, "WITH d AS (DELETE FROM delegations WHERE item = $1 RETURNING 1) SELECT COUNT(*) FROM d"},
			{&c.ApprovalRequests, "WITH d AS (DELETE FROM approval_requests WHERE permission = $1 RETURNING 1) SELECT COUNT(*) FROM d"},
		}
		for _, q := range counts {
			if err := tx.QueryRowContext(ctx, q.query, name).Scan(q.dst); err != nil {
				return mapErr(err)
			}
		}
		res, err := tx.ExecContext(ctx, "DELETE FROM items WHERE name = $1", name)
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

// AddChild checks for a cycle and inserts the edge under a transaction-
// scoped advisory lock. Without it two transactions adding x->y and y->x
// each see a graph without the other's edge and both commit, closing a loop.
// The lock serialises AddChild across every connection and process using
// the database; it is released at commit or rollback.
func (s *Store) AddChild(ctx context.Context, parent, child string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", lockAddChild); err != nil {
			return fmt.Errorf("pgstore: add child lock: %w", mapErr(err))
		}
		// Locking parent serialises this with UpdateItem, which locks the
		// same row before it looks for children.
		p, err := getItem(ctx, tx, parent, lockUpdate)
		if err != nil {
			return err
		}
		c, err := getItem(ctx, tx, child, lockKeyShare)
		if err != nil {
			return err
		}
		if err := gk.ValidateEdge(p, c); err != nil {
			return err
		}
		// parent reachable from child (or equal) means the edge closes a loop.
		var cyc bool
		err = tx.QueryRowContext(ctx, `
			WITH RECURSIVE down(n) AS (
				SELECT $1::text COLLATE "C"
				UNION
				SELECT c.child FROM item_children c JOIN down ON c.parent = down.n
			)
			SELECT EXISTS (SELECT 1 FROM down WHERE n = $2)`, child, parent).Scan(&cyc)
		if err != nil {
			return mapErr(err)
		}
		if cyc {
			return fmt.Errorf("edge %q -> %q: %w", parent, child, gk.ErrCycle)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO item_children (parent, child) VALUES ($1, $2)", parent, child); err != nil {
			return fmt.Errorf("edge %q -> %q: %w", parent, child, mapErr(err))
		}
		return audit(ctx, tx, gk.AuditEdgeAdd, "", parent, "", gk.EdgeDetail{Parent: parent, Child: child})
	})
}

func (s *Store) RemoveChild(ctx context.Context, parent, child string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM item_children WHERE parent = $1 AND child = $2", parent, child)
		if err := requireAffected(res, err, fmt.Sprintf("edge %q -> %q", parent, child)); err != nil {
			return err
		}
		return audit(ctx, tx, gk.AuditEdgeRemove, "", parent, "", gk.EdgeDetail{Parent: parent, Child: child})
	})
}

func (s *Store) Children(ctx context.Context, name string) ([]string, error) {
	return collect(ctx, s.db, scanString, "SELECT child FROM item_children WHERE parent = $1 ORDER BY child", name)
}

func (s *Store) Parents(ctx context.Context, name string) ([]string, error) {
	return collect(ctx, s.db, scanString, "SELECT parent FROM item_children WHERE child = $1 ORDER BY parent", name)
}
