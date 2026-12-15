// Package pgstore is a gatekeeper.Store backed by PostgreSQL, using the
// pgx driver through database/sql. Several processes or hosts can share one
// database: every mutation and its audit entry commit in one transaction,
// and audit sequence numbers are issued in commit order, so
// Store.LatestAuditSeq works as a cross-process revision number for
// cachestore.
//
// Use Open to connect with a DSN, or New to wrap a *sql.DB you configured
// yourself (pool limits, a pgxpool via stdlib.OpenDBFromPool, ...).
//
// Limit: PostgreSQL text cannot hold NUL bytes or invalid UTF-8, so names and
// other strings containing them fail with the driver error (SQLSTATE 22021)
// where memstore and sqlitestore accept them.
package pgstore

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver
	gk "github.com/xmonader/gatekeeper"
)

//go:embed schema.sql
var schemaV1 string

// migrations[i] upgrades the schema from version i to i+1. The schema
// version lives in the schema_version table.
var migrations = []string{schemaV1}

// Advisory lock keys. Advisory locks are scoped to one database, so
// independent gatekeeper databases never contend. The keys are arbitrary
// constants.
const (
	lockMigrate  int64 = 0x676b0001
	lockAddChild int64 = 0x676b0002
)

// Store is safe for concurrent use.
type Store struct {
	db    *sql.DB
	owned bool // Close closes db only when Open created it
}

var _ gk.Store = (*Store)(nil)

// Open connects to the database named by dsn (a URL or key=value string
// understood by pgx), applies pending migrations and returns the store.
func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("pgstore: open: %w", err)
	}
	s, err := New(ctx, db)
	if err != nil {
		db.Close()
		return nil, err
	}
	s.owned = true
	return s, nil
}

// New wraps db, applying pending migrations. The caller keeps ownership of
// db: Close on the returned store does not close it. db must use the pgx
// driver (or another driver that surfaces *pgconn.PgError).
func New(ctx context.Context, db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("pgstore: nil *sql.DB")
	}
	s := &Store{db: db}
	if err := s.migrate(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Close releases the connection pool if Open created it.
func (s *Store) Close() error {
	if s.owned {
		return s.db.Close()
	}
	return nil
}

// migrate brings the schema to the latest version. It runs in one
// transaction under an advisory lock, so processes starting at the same
// time apply each migration exactly once, and a failed migration leaves
// the database untouched.
func (s *Store) migrate(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", lockMigrate); err != nil {
			return fmt.Errorf("pgstore: migration lock: %w", mapErr(err))
		}
		if _, err := tx.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)"); err != nil {
			return fmt.Errorf("pgstore: create schema_version: %w", mapErr(err))
		}
		var v int
		err := tx.QueryRowContext(ctx, "SELECT version FROM schema_version").Scan(&v)
		fresh := errors.Is(err, sql.ErrNoRows)
		if err != nil && !fresh {
			return fmt.Errorf("pgstore: read schema version: %w", mapErr(err))
		}
		if v > len(migrations) {
			return fmt.Errorf("pgstore: database schema version %d is newer than supported %d", v, len(migrations))
		}
		if v == len(migrations) {
			return nil
		}
		for ; v < len(migrations); v++ {
			if _, err := tx.ExecContext(ctx, migrations[v]); err != nil {
				return fmt.Errorf("pgstore: migrate to v%d: %w", v+1, mapErr(err))
			}
		}
		if fresh {
			_, err = tx.ExecContext(ctx, "INSERT INTO schema_version (version) VALUES ($1)", v)
		} else {
			_, err = tx.ExecContext(ctx, "UPDATE schema_version SET version = $1", v)
		}
		if err != nil {
			return fmt.Errorf("pgstore: record schema version: %w", mapErr(err))
		}
		return nil
	})
}

// tx runs fn in a read-committed transaction. Every mutation must write its
// audit entry last: the audit step takes the revision row lock, which is
// held until commit, so doing it last keeps the lock window short and means
// a transaction never waits on anything while holding it.
func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	// Set read committed explicitly: under a stricter database default, a
	// check made after waiting for a lock would miss what its holder wrote
	// and the write would fail with a needless ErrConflict.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("pgstore: begin: %w", mapErr(err))
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("pgstore: commit: %w", mapErr(err))
	}
	return nil
}

// PostgreSQL error codes (SQLSTATE) the store translates.
const (
	pgUniqueViolation      = "23505"
	pgForeignKeyViolation  = "23503"
	pgSerializationFailure = "40001"
	pgDeadlockDetected     = "40P01"
	pgLockNotAvailable     = "55P03"
)

// mapErr translates constraint violations into gatekeeper sentinels while
// keeping the driver error in the chain.
func mapErr(err error) error {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return err
	}
	switch pe.Code {
	case pgUniqueViolation:
		return fmt.Errorf("%w: %w", gk.ErrExists, err)
	case pgForeignKeyViolation:
		return fmt.Errorf("%w: %w", gk.ErrNotFound, err)
	case pgSerializationFailure, pgDeadlockDetected, pgLockNotAvailable:
		return fmt.Errorf("%w: %w", gk.ErrConflict, err)
	}
	return err
}
