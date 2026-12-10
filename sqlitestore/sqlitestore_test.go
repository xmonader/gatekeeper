package sqlitestore_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/sqlitestore"
	"github.com/xmonader/gatekeeper/storetest"
)

func open(t *testing.T, path string) *sqlitestore.Store {
	t.Helper()
	s, err := sqlitestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestConformanceMemory(t *testing.T) {
	storetest.Run(t, func(t *testing.T) gk.Store { return open(t, sqlitestore.Memory) })
}

func TestConformanceFile(t *testing.T) {
	storetest.Run(t, func(t *testing.T) gk.Store {
		return open(t, filepath.Join(t.TempDir(), "gate keeper?.db"))
	})
}

func TestPersistsAcrossReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "gk.db")
	now := time.Date(2026, 5, 1, 9, 0, 0, 123, time.UTC)
	clock := func() time.Time { return now }

	s1, err := sqlitestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	m := gk.New(s1, gk.WithClock(clock))
	if _, err := m.CreateItem(ctx, gk.Item{Name: "deploy", Type: gk.PermissionType}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Assign(ctx, gk.Assignment{Subject: "alice", Item: "deploy", Domain: "acme",
		Window: gk.Window{NotAfter: now.Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	s2 := open(t, path)
	m2 := gk.New(s2, gk.WithClock(clock))
	d, err := m2.Check(ctx, gk.Request{Subject: "alice", Item: "deploy", Domain: "acme"})
	if err != nil || !d.Allowed() {
		t.Fatalf("after reopen: %v %v", d.Effect, err)
	}
	if !d.Grant.Assignment.NotAfter.Equal(now.Add(time.Hour)) || !d.Grant.Assignment.CreatedAt.Equal(now) {
		t.Fatalf("times not preserved to the nanosecond: %+v", d.Grant.Assignment)
	}
}

func TestRefusesNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gk.db")
	s := open(t, path)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := sqlitestore.Open(path); err == nil || !strings.Contains(err.Error(), "newer than supported") {
		t.Fatalf("Open on future schema = %v", err)
	}
}

func TestUpgradesV1DatabaseKeepingAssignmentsAsAllows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	schema, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	const at = "'2026-03-01T12:00:00.000000000Z'"
	for _, q := range []string{
		string(schema),
		"INSERT INTO items (name, type, created_at, updated_at) VALUES ('admin', 1, " + at + ", " + at + ")",
		"INSERT INTO assignments (id, subject, item, domain, rule, delegable, created_at) VALUES ('old', 'alice', 'admin', '', '', 1, " + at + ")",
		"PRAGMA user_version = 1",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
	db.Close()

	s := open(t, path)
	a, err := s.GetAssignment(context.Background(), "old")
	if err != nil {
		t.Fatal(err)
	}
	if a.Deny || !a.Delegable {
		t.Fatalf("upgraded assignment = %+v, want allow and delegable", a)
	}
	as, err := s.AssignmentsByItem(context.Background(), "admin")
	if err != nil || len(as) != 1 || as[0].ID != "old" {
		t.Fatalf("AssignmentsByItem after upgrade = %v, %v", as, err)
	}
}
