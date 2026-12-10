package pgstore_test

import (
	"context"
	"database/sql"
	_ "github.com/jackc/pgx/v5/stdlib"
	"strings"
	"sync"
	"testing"

	"github.com/xmonader/gatekeeper/pgstore"
)

func rawDB(t testing.TB, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestOpenMigratesFreshDatabase(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	s, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db := rawDB(t, dsn)
	var v, rows int
	if err := db.QueryRow("SELECT version FROM schema_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT count(*) FROM schema_version").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if v != 1 || rows != 1 {
		t.Fatalf("schema_version = %d in %d rows, want 1 in 1", v, rows)
	}
}

func TestReopenIsIdempotent(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	for i := 0; i < 3; i++ {
		s, err := pgstore.Open(ctx, dsn)
		if err != nil {
			t.Fatalf("open #%d: %v", i, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	var rows int
	if err := rawDB(t, dsn).QueryRow("SELECT count(*) FROM schema_version").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("schema_version has %d rows after reopen, want 1", rows)
	}
}

// Many processes starting against one empty database must not race on the
// migration: every Open succeeds and the schema is applied once.
func TestConcurrentOpenMigratesOnce(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	const n = 12
	var wg sync.WaitGroup
	errs := make([]error, n)
	stores := make([]*pgstore.Store, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			stores[i], errs[i] = pgstore.Open(ctx, dsn)
		}()
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("open #%d: %v", i, err)
		}
		defer stores[i].Close()
	}
	var rows int
	if err := rawDB(t, dsn).QueryRow("SELECT count(*) FROM schema_version").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("schema_version has %d rows, want 1", rows)
	}
}

func TestRefusesNewerSchema(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	s, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := rawDB(t, dsn).Exec("UPDATE schema_version SET version = 99"); err != nil {
		t.Fatal(err)
	}
	s, err = pgstore.Open(ctx, dsn)
	if err == nil {
		s.Close()
		t.Fatal("Open accepted a database with a newer schema")
	}
	if !strings.Contains(err.Error(), "newer than supported") {
		t.Fatalf("error = %v, want mention of newer schema", err)
	}
}

// A migration that fails halfway leaves nothing behind.
func TestFailedMigrationRollsBack(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	db := rawDB(t, dsn)
	// A pre-existing table with a schema table name collision makes the
	// v1 migration fail after earlier statements have run.
	if _, err := db.Exec("CREATE TABLE audit_log (x int)"); err != nil {
		t.Fatal(err)
	}
	if s, err := pgstore.Open(ctx, dsn); err == nil {
		s.Close()
		t.Fatal("Open succeeded despite a conflicting table")
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM information_schema.tables WHERE table_name IN ('items','schema_version')").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("failed migration left %d tables behind", n)
	}
}

func TestNewDoesNotCloseCallersPool(t *testing.T) {
	ctx := context.Background()
	db := rawDB(t, newDatabase(t))
	s, err := pgstore.New(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("pool closed by Store.Close: %v", err)
	}
	if _, err := pgstore.New(ctx, nil); err == nil {
		t.Fatal("New(nil) succeeded")
	}
}
