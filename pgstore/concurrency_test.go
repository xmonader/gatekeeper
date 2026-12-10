package pgstore_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/pgstore"
)

// Rings of three items: a->b, b->c and c->a are added at the same moment
// from three independent connection pools. Whatever the interleaving, at
// most two edges may commit. Without a cross-connection lock around the
// check and insert, each transaction sees the other two edges missing and
// all three commit.
func TestConcurrentAddChildRingsNeverCycle(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	pools := []*pgstore.Store{openStore(t, dsn), openStore(t, dsn), openStore(t, dsn)}
	const rounds = 80

	for r := 0; r < rounds; r++ {
		names := [3]string{fmt.Sprintf("a%d", r), fmt.Sprintf("b%d", r), fmt.Sprintf("c%d", r)}
		for _, n := range names {
			if err := pools[0].CreateItem(ctx, gk.Item{Name: n, Type: gk.RoleType}); err != nil {
				t.Fatal(err)
			}
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, 3)
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[i] = pools[i].AddChild(ctx, names[i], names[(i+1)%3])
			}()
		}
		close(start)
		wg.Wait()
		won := 0
		for _, err := range errs {
			switch {
			case err == nil:
				won++
			case errors.Is(err, gk.ErrCycle):
			default:
				t.Fatalf("round %d: unexpected error: %v", r, err)
			}
		}
		if won != 2 {
			t.Fatalf("round %d: %d of 3 ring edges committed (errs %v); exactly 2 must", r, won, errs)
		}
	}
}

// Many writers insert random edges among a small set of items from
// several pools; the committed graph must be acyclic.
func TestConcurrentRandomEdgesStayAcyclic(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	const items, workers, attempts = 10, 6, 60
	pools := make([]*pgstore.Store, workers)
	for i := range pools {
		pools[i] = openStore(t, dsn)
	}
	for i := 0; i < items; i++ {
		if err := pools[0].CreateItem(ctx, gk.Item{Name: fmt.Sprintf("n%02d", i), Type: gk.RoleType}); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < attempts; k++ {
				// A deterministic pseudo-random walk, different per worker.
				p := (w*7 + k*3) % items
				c := (w*5 + k*11 + 1) % items
				err := pools[w].AddChild(ctx, fmt.Sprintf("n%02d", p), fmt.Sprintf("n%02d", c))
				if err != nil && !errors.Is(err, gk.ErrCycle) && !errors.Is(err, gk.ErrExists) {
					t.Errorf("AddChild: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	// Kahn's algorithm: an acyclic graph can be fully peeled by in-degree.
	indeg := map[string]int{}
	kids := map[string][]string{}
	list, err := pools[0].ListItems(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range list {
		indeg[it.Name] += 0
		cs, err := pools[0].Children(ctx, it.Name)
		if err != nil {
			t.Fatal(err)
		}
		kids[it.Name] = cs
		for _, c := range cs {
			indeg[c]++
		}
	}
	var queue []string
	for n, d := range indeg {
		if d == 0 {
			queue = append(queue, n)
		}
	}
	seen := 0
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		seen++
		for _, c := range kids[n] {
			if indeg[c]--; indeg[c] == 0 {
				queue = append(queue, c)
			}
		}
	}
	if seen != len(list) {
		t.Fatalf("hierarchy has a cycle: only %d of %d items topologically sortable", seen, len(list))
	}
}

// Deleting both ends of an edge at once must report that edge exactly once
// across the two audit entries.
func TestConcurrentDeleteCountsSharedEdgeOnce(t *testing.T) {
	ctx := context.Background()
	dsn := newDatabase(t)
	pools := []*pgstore.Store{openStore(t, dsn), openStore(t, dsn)}
	for r := 0; r < 40; r++ {
		names := []string{fmt.Sprintf("x%d", r), fmt.Sprintf("y%d", r)}
		for _, n := range names {
			if err := pools[0].CreateItem(ctx, gk.Item{Name: n, Type: gk.RoleType}); err != nil {
				t.Fatal(err)
			}
		}
		if err := pools[0].AddChild(ctx, names[0], names[1]); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := range names {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := pools[i].DeleteItem(ctx, names[i]); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		total := 0
		for _, n := range names {
			es, err := pools[0].ListAudit(ctx, gk.AuditFilter{Item: n, Action: gk.AuditItemDelete})
			if err != nil || len(es) != 1 {
				t.Fatalf("delete entries for %s = %v, %v", n, es, err)
			}
			var d gk.ItemDeleteDetail
			if err := json.Unmarshal(es[0].Detail, &d); err != nil {
				t.Fatal(err)
			}
			total += d.Cascaded.Edges
		}
		if total != 1 {
			t.Fatalf("round %d: edge counted %d times across both delete entries, want 1", r, total)
		}
	}
}

// Names sort bytewise, like Go strings, whatever the database collation:
// an en_US database would put "a" before "B" and "_" before letters.
func TestOrderingMatchesGoStringOrder(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, newDatabase(t))
	names := []string{"b", "B", "a", "A", "_x", "Z", "é", "e", "a-b", "a_b", "ab", "10", "9", "~", " space"}
	for _, n := range names {
		if err := s.CreateItem(ctx, gk.Item{Name: n, Type: gk.RoleType}); err != nil {
			t.Fatal(err)
		}
	}
	want := append([]string(nil), names...)
	sort.Strings(want)

	items, err := s.ListItems(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items {
		got = append(got, it.Name)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("ListItems order = %q, want %q", got, want)
	}

	if err := s.CreateItem(ctx, gk.Item{Name: "parent", Type: gk.RoleType}); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := s.AddChild(ctx, "parent", n); err != nil {
			t.Fatal(err)
		}
	}
	kids, err := s.Children(ctx, "parent")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(kids) != fmt.Sprint(want) {
		t.Fatalf("Children order = %q, want %q", kids, want)
	}

	// Ties on CreatedAt (including the zero time) break by id, bytewise,
	// with unset times first.
	ids := []string{"b", "B", "a", "_", "Z"}
	for _, id := range ids {
		if err := s.CreateAssignment(ctx, gk.Assignment{ID: id, Subject: "s", Item: "parent", Domain: "d"}); err != nil {
			t.Fatal(err)
		}
	}
	early := gk.Assignment{ID: "zz", Subject: "s", Item: "parent", Domain: "d", CreatedAt: time.Date(2000, 1, 1, 0, 0, 0, 1, time.UTC)}
	if err := s.CreateAssignment(ctx, early); err != nil {
		t.Fatal(err)
	}
	as, err := s.AssignmentsBySubject(ctx, "s")
	if err != nil {
		t.Fatal(err)
	}
	var gotIDs []string
	for _, a := range as {
		gotIDs = append(gotIDs, a.ID)
	}
	sort.Strings(ids)
	wantIDs := append(ids, "zz")
	if fmt.Sprint(gotIDs) != fmt.Sprint(wantIDs) {
		t.Fatalf("assignment order = %q, want %q", gotIDs, wantIDs)
	}
}

// Times round-trip to the nanosecond across the whole supported range,
// which timestamptz (microseconds) could not do.
func TestTimesKeepNanosecondsAndYearRange(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, newDatabase(t))
	if err := s.CreateItem(ctx, gk.Item{Name: "p", Type: gk.PermissionType}); err != nil {
		t.Fatal(err)
	}
	first := time.Date(1, 1, 1, 0, 0, 0, 1, time.UTC)
	last := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	a := gk.Assignment{ID: "a", Subject: "s", Item: "p", Domain: "d", CreatedAt: first,
		Window: gk.Window{NotBefore: first, NotAfter: last}}
	if err := s.CreateAssignment(ctx, a); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetAssignment(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	if !got.CreatedAt.Equal(first) || !got.NotBefore.Equal(first) || !got.NotAfter.Equal(last) {
		t.Fatalf("times = %v %v %v, want %v %v %v", got.CreatedAt, got.NotBefore, got.NotAfter, first, first, last)
	}
}
