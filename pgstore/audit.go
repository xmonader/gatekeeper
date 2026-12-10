package pgstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	gk "github.com/xmonader/gatekeeper"
)

// audit appends an entry inside tx, so it commits or rolls back with the
// mutation it describes.
//
// The sequence number comes from the single gk_revision row, not from a
// SEQUENCE. The UPDATE takes that row's lock and tx holds it until commit,
// so concurrent writers queue up and Seq order equals commit order: a reader
// that sees Seq 10 is guaranteed to see 9 too. It must be the last
// statement of the transaction, so nothing waits while the lock is held.
func audit(ctx context.Context, tx *sql.Tx, action gk.AuditAction, subject, item, domain string, detail any) error {
	e, err := gk.NewAuditEntry(ctx, action, subject, item, domain, detail)
	if err != nil {
		return err
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, "UPDATE gk_revision SET n = n + 1 WHERE id = 1 RETURNING n").Scan(&seq); err != nil {
		return fmt.Errorf("pgstore: next audit seq for %s: %w", action, mapErr(err))
	}
	_, err = tx.ExecContext(ctx,
		"INSERT INTO audit_log (seq, at, actor, action, subject, item, domain, detail) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
		seq, encTime(e.At), e.Actor, string(e.Action), e.Subject, e.Item, e.Domain, string(e.Detail))
	if err != nil {
		return fmt.Errorf("pgstore: write audit entry %s: %w", action, mapErr(err))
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
	if f.AfterSeq > math.MaxInt64 {
		return []gk.AuditEntry{}, nil
	}
	var q strings.Builder
	q.WriteString("SELECT seq, at, actor, action, subject, item, domain, detail FROM audit_log WHERE seq > $1")
	args := []any{int64(f.AfterSeq)}
	// and appends " AND <col> <op> $n" for the next argument.
	and := func(col, op string, v any) {
		args = append(args, v)
		q.WriteString(" AND " + col + " " + op + " $" + strconv.Itoa(len(args)))
	}
	if f.Subject != "" {
		and("subject", "=", f.Subject)
	}
	if f.Item != "" {
		and("item", "=", f.Item)
	}
	if f.Action != "" {
		and("action", "=", string(f.Action))
	}
	if !f.Since.IsZero() {
		and("at", ">=", encTime(f.Since))
	}
	if !f.Until.IsZero() {
		and("at", "<", encTime(f.Until))
	}
	args = append(args, f.ClampedLimit())
	q.WriteString(" ORDER BY seq LIMIT $" + strconv.Itoa(len(args)))
	return collect(ctx, s.db, scanAudit, q.String(), args...)
}

// LatestAuditSeq reads the revision counter rather than MAX(seq), so it
// keeps its value after PruneAudit empties the table. Every committed
// mutation advanced the counter, and the counter row commits atomically with
// the audit row it numbered.
func (s *Store) LatestAuditSeq(ctx context.Context) (uint64, error) {
	var seq int64
	if err := s.db.QueryRowContext(ctx, "SELECT n FROM gk_revision WHERE id = 1").Scan(&seq); err != nil {
		return 0, fmt.Errorf("pgstore: latest audit seq: %w", mapErr(err))
	}
	return uint64(seq), nil
}

func (s *Store) PruneAudit(ctx context.Context, before time.Time) (int, error) {
	if before.IsZero() {
		return 0, nil
	}
	res, err := s.db.ExecContext(ctx, "DELETE FROM audit_log WHERE at < $1", encTime(before))
	if err != nil {
		return 0, fmt.Errorf("pgstore: prune audit: %w", mapErr(err))
	}
	n, err := res.RowsAffected()
	return int(n), err
}
