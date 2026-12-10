package gatekeeper

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWindowContains(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	cases := []struct {
		name string
		w    Window
		at   time.Time
		want bool
	}{
		{"unbounded", Window{}, t0, true},
		{"before start", Window{NotBefore: t1}, t0, false},
		{"at start inclusive", Window{NotBefore: t0}, t0, true},
		{"at end exclusive", Window{NotAfter: t1}, t1, false},
		{"just before end", Window{NotAfter: t1}, t1.Add(-time.Nanosecond), true},
		{"inside bounded", Window{NotBefore: t0, NotAfter: t1}, t0.Add(time.Minute), true},
	}
	for _, c := range cases {
		if got := c.w.Contains(c.at); got != c.want {
			t.Errorf("%s: Contains = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestWindowValid(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !(Window{}).Valid() || !(Window{NotBefore: t0}).Valid() {
		t.Fatal("half-open windows must be valid")
	}
	if (Window{NotBefore: t0, NotAfter: t0}).Valid() {
		t.Fatal("empty window must be invalid")
	}
	if (Window{NotBefore: t0.Add(time.Second), NotAfter: t0}).Valid() {
		t.Fatal("inverted window must be invalid")
	}
	if !(Window{NotAfter: time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)}).Valid() {
		t.Fatal("year 9999 must be valid")
	}
	if (Window{NotAfter: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}).Valid() {
		t.Fatal("year 10000 must be invalid")
	}
}

func TestValidateName(t *testing.T) {
	for _, bad := range []string{"", " x", "x ", strings.Repeat("a", 256)} {
		if err := validateName("item", bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("validateName(%q) = %v, want ErrInvalid", bad, err)
		}
	}
	if err := validateName("item", "posts:update"); err != nil {
		t.Fatal(err)
	}
}

func TestDomainCovers(t *testing.T) {
	if !domainCovers(GlobalDomain, "acme") || !domainCovers("acme", "acme") || domainCovers("acme", "other") || domainCovers("acme", GlobalDomain) {
		t.Fatal("domainCovers semantics broken")
	}
}

func TestApprovalPolicyValidate(t *testing.T) {
	ok := ApprovalPolicy{Required: 2, ApproverPermission: "wire:approve", TTL: time.Hour}
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []ApprovalPolicy{
		{Required: 0, ApproverPermission: "a", TTL: time.Hour},
		{Required: 1, ApproverPermission: "", TTL: time.Hour},
		{Required: 1, ApproverPermission: "a", TTL: 0},
	} {
		if err := p.validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("validate(%+v) = %v, want ErrInvalid", p, err)
		}
	}
}
