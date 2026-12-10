package sqlitestore_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
)

func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestAuditSeqSurvivesPruneAndReopen(t *testing.T) {
	ctx := gk.WithActor(context.Background(), "root")
	path := filepath.Join(t.TempDir(), "gk.db")

	s := open(t, path)
	for _, n := range []string{"a", "b", "c"} {
		if err := s.CreateItem(ctx, gk.Item{Name: n, Type: gk.RoleType}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.PruneAudit(ctx, time.Now().Add(time.Hour)); err != nil || n != 3 {
		t.Fatalf("prune = %d, %v", n, err)
	}
	if hi, err := s.LatestAuditSeq(ctx); err != nil || hi != 3 {
		t.Fatalf("LatestAuditSeq after emptying = %d, %v; want 3", hi, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = open(t, path)
	if err := s.CreateItem(ctx, gk.Item{Name: "d", Type: gk.RoleType}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListAudit(ctx, gk.AuditFilter{})
	if err != nil || len(got) != 1 || got[0].Seq != 4 || got[0].Actor != "root" {
		t.Fatalf("entries after reopen = %+v, %v; want one with seq 4", got, err)
	}
}

func TestAuditRowsAreAppendOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gk.db")
	s := open(t, path)
	if err := s.CreateItem(context.Background(), gk.Item{Name: "a", Type: gk.RoleType}); err != nil {
		t.Fatal(err)
	}
	_, err := rawDB(t, path).Exec("UPDATE audit_log SET actor = 'forged'")
	if err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("UPDATE audit_log = %v, want append-only error", err)
	}
}

// If the audit row cannot be written, the mutation must not survive.
func TestMutationRollsBackWhenAuditWriteFails(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "gk.db")
	s := open(t, path)
	if _, err := rawDB(t, path).Exec("ALTER TABLE audit_log RENAME TO audit_log_moved"); err != nil {
		t.Fatal(err)
	}
	err := s.CreateItem(ctx, gk.Item{Name: "ghost", Type: gk.RoleType})
	if err == nil || !strings.Contains(err.Error(), "audit") {
		t.Fatalf("CreateItem with broken audit table = %v, want audit error", err)
	}
	if _, err := s.GetItem(ctx, "ghost"); !errors.Is(err, gk.ErrNotFound) {
		t.Fatalf("item survived failed audit write: %v", err)
	}
}
