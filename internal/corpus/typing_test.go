package corpus

import (
	"math"
	"reflect"
	"testing"
)

// Scalar typing is part of the binding hash: the encoder tags text, integers,
// unsigned integers, floats, booleans and null differently, and the type comes
// from the YAML decoder. This pins what goccy/go-yaml v1.19.2, kept's decoder,
// produces for the scalars where YAML readers disagree, so a decoder upgrade
// that changes any of them fails here and in the golden vectors
// (internal/canonical/testdata/golden/vectors/scalar) before it changes a hash.
func TestScalarTypingIsPinned(t *testing.T) {
	for _, tc := range []struct {
		yaml string
		want any
	}{
		{"2026-12-05", "2026-12-05"},
		{"2026-12-05T10:00:00Z", "2026-12-05T10:00:00Z"},
		{"yes", "yes"},
		{"on", "on"},
		{"1e3", "1e3"},
		{"0o17", uint64(15)},
		{"012", uint64(10)},
		{"1_000", uint64(1000)},
		{"-3", int64(-3)},
		{"0.5", 0.5},
		{".inf", math.Inf(1)},
		{"~", nil},
		{"true", true},
		{`"12"`, "12"},
	} {
		fm, err := decode([]byte("v: " + tc.yaml))
		if err != nil {
			t.Fatalf("%s: %v", tc.yaml, err)
		}
		got := fm["v"]
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s decodes to %#v (%T), want %#v (%T)", tc.yaml, got, got, tc.want, tc.want)
		}
	}
}
