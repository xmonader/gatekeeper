package gatekeeper

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestAuditContext(t *testing.T) {
	ctx := context.Background()
	if got := AuditInfoFromContext(ctx); got != (AuditInfo{}) {
		t.Fatalf("empty ctx info = %+v", got)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	ctx = withAuditTime(WithActor(ctx, "alice"), at)
	if got := AuditInfoFromContext(ctx); got.Actor != "alice" || !got.At.Equal(at) {
		t.Fatalf("info = %+v", got)
	}
	// Re-setting the actor keeps the time.
	ctx = WithActor(ctx, "bob")
	if got := AuditInfoFromContext(ctx); got.Actor != "bob" || !got.At.Equal(at) {
		t.Fatalf("info = %+v", got)
	}
}

func TestNewAuditEntry(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 6, time.FixedZone("x", 3600))
	ctx := withAuditTime(WithActor(context.Background(), "alice"), at)
	e, err := NewAuditEntry(ctx, AuditAssignmentCreate, "bob", "admin", "d", Assignment{ID: "a1", Delegable: true})
	if err != nil {
		t.Fatal(err)
	}
	if e.Actor != "alice" || !e.At.Equal(at) || e.At.Location() != time.UTC || e.Action != AuditAssignmentCreate {
		t.Fatalf("entry = %+v", e)
	}
	var a Assignment
	if err := json.Unmarshal(e.Detail, &a); err != nil || a.ID != "a1" || !a.Delegable {
		t.Fatalf("detail %s: %v %+v", e.Detail, err, a)
	}

	// No metadata: empty actor, time falls back to now.
	before := time.Now().Add(-time.Second)
	e, err = NewAuditEntry(context.Background(), AuditItemCreate, "", "x", "", Item{Name: "x"})
	if err != nil || e.Actor != "" || e.At.Before(before) {
		t.Fatalf("fallback entry = %+v, %v", e, err)
	}

	if _, err := NewAuditEntry(context.Background(), AuditItemCreate, "", "x", "", make(chan int)); err == nil {
		t.Fatal("unencodable detail accepted")
	}
}

func TestAuditFilterMatches(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e := AuditEntry{Seq: 5, At: t0, Action: AuditEdgeAdd, Subject: "s", Item: "i"}
	cases := []struct {
		name string
		f    AuditFilter
		want bool
	}{
		{"zero", AuditFilter{}, true},
		{"after equal", AuditFilter{AfterSeq: 5}, false},
		{"after lower", AuditFilter{AfterSeq: 4}, true},
		{"subject", AuditFilter{Subject: "x"}, false},
		{"item", AuditFilter{Item: "i"}, true},
		{"action", AuditFilter{Action: AuditEdgeRemove}, false},
		{"since inclusive", AuditFilter{Since: t0}, true},
		{"since after", AuditFilter{Since: t0.Add(1)}, false},
		{"until exclusive", AuditFilter{Until: t0}, false},
		{"until after", AuditFilter{Until: t0.Add(1)}, true},
	}
	for _, c := range cases {
		if got := c.f.Matches(e); got != c.want {
			t.Errorf("%s: Matches = %v, want %v", c.name, got, c.want)
		}
	}
	for limit, want := range map[int]int{0: 1000, -3: 1000, 7: 7, 1000: 1000, 5000: 1000} {
		if got := (AuditFilter{Limit: limit}).ClampedLimit(); got != want {
			t.Errorf("ClampedLimit(%d) = %d, want %d", limit, got, want)
		}
	}
}
