package memstore_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/memstore"
)

func TestAuditAtomicWithMutation(t *testing.T) {
	ctx := gk.WithActor(context.Background(), "root")
	s := memstore.New()
	it := gk.Item{Name: "admin", Type: gk.RoleType}
	if err := s.CreateItem(ctx, it); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateItem(ctx, it); !errors.Is(err, gk.ErrExists) {
		t.Fatalf("duplicate create: %v", err)
	}
	if err := s.AddChild(ctx, "admin", "admin"); !errors.Is(err, gk.ErrCycle) {
		t.Fatalf("self edge: %v", err)
	}
	got, err := s.ListAudit(ctx, gk.AuditFilter{})
	if err != nil || len(got) != 1 || got[0].Seq != 1 || got[0].Actor != "root" || got[0].Action != gk.AuditItemCreate {
		t.Fatalf("entries after one success and two failures = %+v, %v", got, err)
	}

	if err := s.CreateAssignment(ctx, gk.Assignment{ID: "a", Subject: "u", Item: "admin", Delegable: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteItem(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.ListAudit(ctx, gk.AuditFilter{Action: gk.AuditItemDelete})
	if len(got) != 1 {
		t.Fatalf("delete entries = %+v", got)
	}
	var d gk.ItemDeleteDetail
	if err := json.Unmarshal(got[0].Detail, &d); err != nil || d.Cascaded.Assignments != 1 || d.Item.Name != "admin" {
		t.Fatalf("delete detail %s: %v", got[0].Detail, err)
	}

	hi, _ := s.LatestAuditSeq(ctx)
	n, err := s.PruneAudit(ctx, time.Now().Add(time.Hour))
	if err != nil || n != 3 {
		t.Fatalf("prune = %d, %v", n, err)
	}
	if err := s.CreateItem(ctx, it); err != nil {
		t.Fatal(err)
	}
	got, _ = s.ListAudit(ctx, gk.AuditFilter{})
	if len(got) != 1 || got[0].Seq != hi+1 {
		t.Fatalf("after prune entries = %+v, want seq %d", got, hi+1)
	}
}
