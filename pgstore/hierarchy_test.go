package pgstore_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	gk "github.com/xmonader/gatekeeper"
)

// waitBlocked waits until n sessions of the current database wait for a lock.
func waitBlocked(t *testing.T, db *sql.DB, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var got int
		err := db.QueryRow(`SELECT COUNT(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&got)
		if err != nil {
			t.Fatal(err)
		}
		if got == n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("never saw %d blocked sessions", n)
}

// pauseAddChild starts AddChild(parent, child) and returns once it has done
// its checks and is blocked on inserting the edge. resume lets it finish and
// returns its error.
func pauseAddChild(t *testing.T, s gk.Store, db *sql.DB) (resume func() error) {
	t.Helper()
	blocker, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blocker.Rollback() })
	// SHARE lets others read item_children but not write it.
	if _, err := blocker.Exec("LOCK TABLE item_children IN SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.AddChild(context.Background(), "parent", "child") }()
	waitBlocked(t, db, 1)
	return func() error {
		if err := blocker.Rollback(); err != nil {
			t.Fatal(err)
		}
		return <-done
	}
}

func createPermissions(t *testing.T, s gk.Store, names ...string) {
	t.Helper()
	for _, n := range names {
		if err := s.CreateItem(context.Background(), gk.Item{Name: n, Type: gk.PermissionType}); err != nil {
			t.Fatal(err)
		}
	}
}

func openDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// Without a lock on the child, another process could delete it and recreate
// it as a role after AddChild checked its type.
func TestAddChildLocksChild(t *testing.T) {
	dsn := newDatabase(t)
	s, db := openStore(t, dsn), openDB(t, dsn)
	createPermissions(t, s, "parent", "child")
	resume := pauseAddChild(t, s, db)

	var name string
	err := db.QueryRow("SELECT name FROM items WHERE name = 'child' FOR UPDATE NOWAIT").Scan(&name)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "55P03" {
		t.Errorf("locking the child for deletion: got %v, want lock_not_available (55P03)", err)
	}
	if err := resume(); err != nil {
		t.Fatal(err)
	}
}

// A database that defaults to repeatable read must not turn a rule violation
// into a spurious conflict.
func TestUpdateItemIgnoresDefaultIsolation(t *testing.T) {
	dsn := newDatabase(t)
	if _, err := openDB(t, dsn).Exec(`DO $$ BEGIN EXECUTE format(
		'ALTER DATABASE %I SET default_transaction_isolation = ''repeatable read''', current_database()); END $$`); err != nil {
		t.Fatal(err)
	}
	s, db := openStore(t, dsn), openDB(t, dsn)
	createPermissions(t, s, "parent", "child")
	resume := pauseAddChild(t, s, db)

	updated := make(chan error, 1)
	go func() {
		updated <- s.UpdateItem(context.Background(), gk.Item{Name: "parent", Type: gk.PermissionType,
			Approval: &gk.ApprovalPolicy{Required: 1, ApproverPermission: "approve", TTL: time.Hour}})
	}()
	waitBlocked(t, db, 2)
	if err := resume(); err != nil {
		t.Fatal(err)
	}
	if err := <-updated; !errors.Is(err, gk.ErrInvalid) {
		t.Fatalf("UpdateItem = %v, want ErrInvalid", err)
	}
}
