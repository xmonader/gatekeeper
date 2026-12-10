package gatekeeper

import (
	"errors"
	"testing"
)

func TestParamsDigest(t *testing.T) {
	a, err := ParamsDigest(map[string]any{"amount": 500, "to": "acct-1", "meta": map[string]any{"z": 1, "a": 2}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ParamsDigest(map[string]any{"meta": map[string]any{"a": 2, "z": 1}, "to": "acct-1", "amount": 500})
	if a != b {
		t.Fatal("digest must not depend on map order")
	}
	c, _ := ParamsDigest(map[string]any{"amount": 501, "to": "acct-1", "meta": map[string]any{"z": 1, "a": 2}})
	if a == c {
		t.Fatal("different params must differ")
	}
	n, _ := ParamsDigest(nil)
	e, _ := ParamsDigest(map[string]any{})
	if n != e || len(n) != 64 {
		t.Fatalf("nil and empty must match: %q %q", n, e)
	}
	if _, err := ParamsDigest(map[string]any{"f": func() {}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unserializable params: %v", err)
	}
}
