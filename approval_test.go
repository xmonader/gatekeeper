package gatekeeper

import (
	"encoding/json"
	"errors"
	"math"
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

func TestParamsDigestRejectsLossyValues(t *testing.T) {
	type amt struct{ v int }
	for name, p := range map[string]map[string]any{
		"invalid utf8 value":  {"account": "acct-\xff"},
		"invalid utf8 key":    {"acc\xfe": 1},
		"nested invalid utf8": {"to": []any{map[string]any{"a": "\xff"}}},
		"struct":              {"amount": amt{100}},
		"pointer":             {"amount": new(int)},
		"nan":                 {"x": math.NaN()},
		"int-keyed map":       {"m": map[int]string{1: "a"}},
		"custom marshaler":    {"x": lossy(5)},
		"byte slice":          {"cmd": []byte("rm -rf /")},
		"named byte slice":    {"cmd": json.RawMessage(`1`)},
		"json.Number":         {"n": json.Number("100")},
		"float32":             {"f": float32(0.1)},
	} {
		if _, err := ParamsDigest(p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	if _, err := ParamsDigest(cyclic); !errors.Is(err, ErrInvalid) {
		t.Errorf("cyclic params: err = %v, want ErrInvalid", err)
	}
	ok := map[string]any{"s": "é", "n": 1, "u": uint8(2), "f": 1.5, "b": true, "nil": nil,
		"list": []string{"a"}, "arr": [2]int{1, 2}, "bytes-as-array": [2]byte{1, 2}, "m": map[string]int{"k": 1}, "any": []any{1, "x"}}
	if _, err := ParamsDigest(ok); err != nil {
		t.Fatalf("plain values rejected: %v", err)
	}
}

type lossy int

func (lossy) MarshalJSON() ([]byte, error) { return []byte("0"), nil }
