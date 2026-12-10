package pgstore_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/pgstore"
)

// The audit Seq doubles as a revision number: consumers page with AfterSeq
// and cachestore compares LatestAuditSeq. Both break if a reader can see
// Seq 10 committed while Seq 9 is still in flight, which is what a SEQUENCE
// allows and the gk_revision counter row prevents.
//
// Several writers, each on its own connection pool, create items while
// readers (a) page forward with an AfterSeq cursor and require every page to
// continue exactly where the last stopped, and (b) read LatestAuditSeq and
// then require every Seq up to it to be listable.
func TestAuditSeqIsVisibleInCommitOrder(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	const writers, each, readers = 8, 60, 3

	var stores []*pgstore.Store
	for i := 0; i < writers+readers; i++ {
		stores = append(stores, openStore(t, dsn))
	}

	var done atomic.Bool
	var wg sync.WaitGroup
	failures := make(chan string, 64)
	fail := func(format string, args ...any) {
		select {
		case failures <- fmt.Sprintf(format, args...):
		default:
		}
	}

	var rwg sync.WaitGroup
	for r := 0; r < readers; r++ {
		rwg.Add(1)
		go func(s *pgstore.Store) {
			defer rwg.Done()
			var cursor uint64
			for {
				finished := done.Load() // read before the data so a final pass sees everything
				latest, err := s.LatestAuditSeq(ctx)
				if err != nil {
					fail("LatestAuditSeq: %v", err)
					return
				}
				for { // drain everything visible
					page, err := s.ListAudit(ctx, gk.AuditFilter{AfterSeq: cursor, Limit: 25})
					if err != nil {
						fail("ListAudit: %v", err)
						return
					}
					for _, e := range page {
						if e.Seq != cursor+1 {
							fail("page after seq %d starts at %d: seq %d skipped by a cursor reader", cursor, e.Seq, cursor+1)
							return
						}
						cursor = e.Seq
					}
					if len(page) < 25 {
						break
					}
				}
				if cursor < latest {
					fail("LatestAuditSeq returned %d but only seqs up to %d are visible", latest, cursor)
					return
				}
				if finished {
					return
				}
			}
		}(stores[writers+r])
	}

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int, s *pgstore.Store) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				it := gk.Item{Name: fmt.Sprintf("item-%d-%d", w, i), Type: gk.RoleType}
				if err := s.CreateItem(ctx, it); err != nil {
					fail("CreateItem: %v", err)
					return
				}
			}
		}(w, stores[w])
	}
	wg.Wait()
	done.Store(true)
	rwg.Wait()
	close(failures)
	for f := range failures {
		t.Error(f)
	}
	if t.Failed() {
		return
	}
	latest, err := stores[0].LatestAuditSeq(ctx)
	if err != nil || latest != writers*each {
		t.Fatalf("LatestAuditSeq = %d, %v; want %d", latest, err, writers*each)
	}
}

// LatestAuditSeq never moves back, even when PruneAudit empties the log, and
// the next Seq continues from it.
func TestLatestAuditSeqSurvivesPrune(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, newDatabase(t))
	for i := 0; i < 3; i++ {
		if err := s.CreateItem(ctx, gk.Item{Name: fmt.Sprintf("i%d", i), Type: gk.RoleType}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.PruneAudit(ctx, time.Now().Add(time.Hour)); err != nil || n != 3 {
		t.Fatalf("PruneAudit = %d, %v; want 3", n, err)
	}
	if got, _ := s.LatestAuditSeq(ctx); got != 3 {
		t.Fatalf("LatestAuditSeq after prune = %d, want 3", got)
	}
	ctx = gk.WithActor(ctx, "a")
	if err := s.CreateItem(ctx, gk.Item{Name: "after", Type: gk.RoleType}); err != nil {
		t.Fatal(err)
	}
	es, err := s.ListAudit(ctx, gk.AuditFilter{})
	if err != nil || len(es) != 1 || es[0].Seq != 4 {
		t.Fatalf("entries after prune = %+v, %v; want one with seq 4", es, err)
	}
}

// A mutation whose audit insert fails must roll back entirely, including
// the revision counter, so Seq numbers stay gapless.
func TestAuditFailureRollsBackMutation(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	s := openStore(t, dsn)
	db := rawDB(t, dsn)

	if err := s.CreateItem(ctx, gk.Item{Name: "keep", Type: gk.RoleType}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateItem(ctx, gk.Item{Name: "other", Type: gk.RoleType}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddChild(ctx, "keep", "other"); err != nil {
		t.Fatal(err)
	}
	before, _ := s.LatestAuditSeq(ctx)

	// Make every audit insert for item.create, item.delete and approval
	// requests fail.
	for _, q := range []string{
		`CREATE FUNCTION fail_audit() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'audit insert refused'; END; $$ LANGUAGE plpgsql`,
		`CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log FOR EACH ROW
			WHEN (NEW.action IN ('item.create', 'item.delete')) EXECUTE FUNCTION fail_audit()`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}

	if err := s.CreateItem(ctx, gk.Item{Name: "ghost", Type: gk.RoleType}); err == nil {
		t.Fatal("CreateItem succeeded although its audit insert failed")
	}
	if _, err := s.GetItem(ctx, "ghost"); !errors.Is(err, gk.ErrNotFound) {
		t.Fatalf("item written without its audit entry: GetItem err = %v", err)
	}
	if err := s.DeleteItem(ctx, "keep"); err == nil {
		t.Fatal("DeleteItem succeeded although its audit insert failed")
	}
	if _, err := s.GetItem(ctx, "keep"); err != nil {
		t.Fatalf("item deleted without its audit entry: %v", err)
	}
	if kids, _ := s.Children(ctx, "keep"); len(kids) != 1 {
		t.Fatalf("cascade removed the edge without the audit entry: children = %v", kids)
	}
	if got, _ := s.LatestAuditSeq(ctx); got != before {
		t.Fatalf("LatestAuditSeq = %d after failed mutations, want unchanged %d", got, before)
	}

	// Drop the trigger: the next mutation succeeds and takes the very next
	// Seq, proving the failed attempts left no gap.
	if _, err := db.Exec(`DROP TRIGGER fail_audit ON audit_log`); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateItem(ctx, gk.Item{Name: "ghost", Type: gk.RoleType}); err != nil {
		t.Fatal(err)
	}
	es, err := s.ListAudit(ctx, gk.AuditFilter{AfterSeq: before})
	if err != nil || len(es) != 1 || es[0].Seq != before+1 {
		t.Fatalf("entries after recovery = %+v, %v; want one with seq %d", es, err, before+1)
	}
}

func TestAuditLogRejectsUpdates(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	s := openStore(t, dsn)
	if err := s.CreateItem(ctx, gk.Item{Name: "x", Type: gk.RoleType}); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB(t, dsn).Exec(`UPDATE audit_log SET actor = 'mallory'`); err == nil {
		t.Fatal("audit_log row was updated")
	}
}
