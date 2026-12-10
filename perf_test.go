package gatekeeper_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync/atomic"
	"testing"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/memstore"
)

type countingStore struct {
	*memstore.Store
	delegationsTo atomic.Int64
}

func (c *countingStore) DelegationsTo(ctx context.Context, s string) ([]gk.Delegation, error) {
	c.delegationsTo.Add(1)
	return c.Store.DelegationsTo(ctx, s)
}

// A denied check over a dense delegation graph must visit each subject a
// bounded number of times, not once per path (width^depth).
func TestDenyOverDenseDelegationGraphIsLinear(t *testing.T) {
	const width, depth = 8, 6
	ctx := context.Background()
	cs := &countingStore{Store: memstore.New()}
	m := gk.New(cs, gk.WithMaxDelegationDepth(depth))
	if _, err := m.CreateItem(ctx, gk.Item{Name: "p", Type: gk.PermissionType}); err != nil {
		t.Fatal(err)
	}
	name := func(layer, i int) string { return fmt.Sprintf("s%d-%d", layer, i) }
	var roots []gk.Assignment
	for i := 0; i < width; i++ {
		a, err := m.Assign(ctx, gk.Assignment{Subject: name(0, i), Item: "p", Delegable: true})
		if err != nil {
			t.Fatal(err)
		}
		roots = append(roots, a)
	}
	for l := 1; l < depth; l++ {
		for i := 0; i < width; i++ {
			for j := 0; j < width; j++ {
				if _, err := m.Delegate(ctx, gk.Delegation{Delegator: name(l-1, j), Delegate: name(l, i), Item: "p", Redelegable: true}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	bottom := name(depth-1, 0)
	if d, _ := m.Check(ctx, gk.Request{Subject: bottom, Item: "p"}); !d.Allowed() {
		t.Fatal("bottom must be allowed while roots hold p")
	}
	for _, a := range roots {
		if err := m.Revoke(ctx, a.ID); err != nil {
			t.Fatal(err)
		}
	}
	cs.delegationsTo.Store(0)
	d, err := m.Check(ctx, gk.Request{Subject: bottom, Item: "p"})
	if err != nil || d.Allowed() {
		t.Fatalf("after revoking roots: %v %v", d.Effect, err)
	}
	if n := cs.delegationsTo.Load(); n > 2*width*depth {
		t.Fatalf("deny explored %d delegation lookups, want <= %d", n, 2*width*depth)
	}
}

// naiveHolds is a memo-free reference for delegation semantics: holder has
// p if no deny assignment applies to them and a matching allow assignment
// exists, or a delegation to holder whose delegator (not on the current
// chain) holds p delegably within depth.
func naiveHolds(as map[string][]gk.Assignment, ds map[string][]gk.Delegation, holder string, depth, max int, delegable bool, visiting map[string]bool) bool {
	for _, a := range as[holder] {
		if a.Deny {
			return false
		}
	}
	for _, a := range as[holder] {
		if !delegable || a.Delegable {
			return true
		}
	}
	if depth >= max {
		return false
	}
	visiting[holder] = true
	defer delete(visiting, holder)
	for _, d := range ds[holder] {
		if (delegable && !d.Redelegable) || visiting[d.Delegator] {
			continue
		}
		if naiveHolds(as, ds, d.Delegator, depth+1, max, true, visiting) {
			return true
		}
	}
	return false
}

func TestDelegationMemoMatchesNaiveReference(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewPCG(1, 2))
	for trial := 0; trial < 300; trial++ {
		const n = 7
		maxDepth := 1 + rng.IntN(4)
		st := memstore.New()
		subj := func(i int) string { return fmt.Sprintf("u%d", i) }
		as := map[string][]gk.Assignment{}
		ds := map[string][]gk.Delegation{}
		st.CreateItem(ctx, gk.Item{Name: "p", Type: gk.PermissionType})
		id := 0
		for i := 0; i < n; i++ {
			if rng.IntN(4) == 0 {
				a := gk.Assignment{ID: fmt.Sprint("a", id), Subject: subj(i), Item: "p", Delegable: rng.IntN(2) == 0}
				id++
				st.CreateAssignment(ctx, a)
				as[a.Subject] = append(as[a.Subject], a)
			}
			// Denies, including pre-emptive ones on subjects with no allow.
			if rng.IntN(5) == 0 {
				a := gk.Assignment{ID: fmt.Sprint("a", id), Subject: subj(i), Item: "p", Deny: true}
				id++
				st.CreateAssignment(ctx, a)
				as[a.Subject] = append(as[a.Subject], a)
			}
		}
		for k := 0; k < 3*n; k++ {
			from, to := rng.IntN(n), rng.IntN(n)
			if from == to {
				continue
			}
			d := gk.Delegation{ID: fmt.Sprintf("d%03d", id), Delegator: subj(from), Delegate: subj(to), Item: "p", Redelegable: rng.IntN(2) == 0}
			id++
			// Store directly: random graphs include links the Manager
			// would refuse at creation but that arise after revocations.
			st.CreateDelegation(ctx, d)
			ds[d.Delegate] = append(ds[d.Delegate], d)
		}
		m := gk.New(st, gk.WithMaxDelegationDepth(maxDepth))
		for i := 0; i < n; i++ {
			want := naiveHolds(as, ds, subj(i), 0, maxDepth, false, map[string]bool{})
			d, err := m.Check(ctx, gk.Request{Subject: subj(i), Item: "p"})
			if err != nil {
				t.Fatal(err)
			}
			if d.Allowed() != want {
				t.Fatalf("trial %d depth %d subject %s: got %v, reference %v", trial, maxDepth, subj(i), d.Allowed(), want)
			}
		}
	}
}
