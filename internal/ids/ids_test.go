package ids

import (
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	for id, ok := range map[string]bool{
		"deliverable:feeder-step-one":         true,
		"decision:0001-x":                     true,
		"file:docs/plans/search.md":           true,
		"file:README":                         true,
		"kind:slug:with:colons":               true,
		"plan:é":                              true,
		"feeder-step-one":                     false, // no kind
		":slug":                               false,
		"kind:":                               false,
		"a b:c":                               false,
		"kind:a b":                            false,
		"kind:a\tb":                           false,
		"kind:a\x00b":                         false,
		`kind:a\b`:                            false,
		"a/b:c":                               false,
		"file:/etc/passwd":                    false,
		"file:docs/":                          false,
		"file:docs//x":                        false,
		"file:.":                              false,
		"file:..":                             false,
		"file:docs/../x":                      false,
		"file:./x":                            false,
		"file:\xff":                           false,
		"file:" + strings.Repeat("x", MaxLen): false,
	} {
		if err := Check(id); (err == nil) != ok {
			t.Errorf("Check(%q) = %v, want ok %v", id, err, ok)
		}
	}
}

func TestBinder(t *testing.T) {
	b, err := ParseBinder("corpus@1")
	if err != nil || b != Corpus || b.String() != "corpus@1" {
		t.Fatalf("corpus@1 = %+v, %v", b, err)
	}
	for _, s := range []string{"corpus", "corpus@0", "corpus@01", "corpus@-1", "Corpus@1", "my binder@1", "x@1.2", "@1", "a/b@1"} {
		if _, err := ParseBinder(s); err == nil {
			t.Errorf("ParseBinder(%q) is valid", s)
		}
	}
}
