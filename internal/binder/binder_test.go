package binder

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/ids"
)

var h = "sha256:" + strings.Repeat("ab", 32)

func TestAListingRoundTrips(t *testing.T) {
	l := &Listing{
		Items: []Item{
			{ID: "plan:b", Path: "plans/b.md", Unbindable: "binds nothing"},
			{ID: "plan:a", Path: "plans/a.md", Hash: h},
		},
		Problems: []Problem{{Problem: "plans/README.md", Detail: "not an entry"}},
	}
	var buf bytes.Buffer
	if err := EncodeListing(&buf, l); err != nil {
		t.Fatal(err)
	}
	want := `{"id":"plan:a","path":"plans/a.md","hash":"` + h + `"}` + "\n" +
		`{"id":"plan:b","path":"plans/b.md","unbindable":"binds nothing"}` + "\n" +
		`{"problem":"plans/README.md","detail":"not an entry"}` + "\n"
	if buf.String() != want {
		t.Fatalf("list printed\n%s\nwant\n%s", buf.String(), want)
	}
	got, err := DecodeListing(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 2 || got.Items[0].ID != "plan:a" || got.Items[1].Unbindable != "binds nothing" || len(got.Problems) != 1 {
		t.Errorf("decoded %+v", got)
	}
	if errs := CheckListing(got); len(errs) > 0 {
		t.Errorf("a good listing breaks the contract: %v", errs)
	}

	d, err := DecodeDescribe([]byte(`{"binder":"files","version":1}` + "\n"))
	if err != nil || d != (ids.Binder{Name: "files", Version: 1}) {
		t.Errorf("describe = %+v, %v", d, err)
	}
}

// writ refuses output it would have to guess at.
func TestTheProtocolRefusesWhatItDoesNotDefine(t *testing.T) {
	for name, line := range map[string]string{
		"not JSON":             `nope`,
		"an array":             `[1]`,
		"two values":           `{"id":"a:b","path":"p","hash":"` + h + `"} {}`,
		"an unknown key":       `{"id":"a:b","path":"p","hash":"` + h + `","extra":1}`,
		"hash and unbindable":  `{"id":"a:b","path":"p","hash":"` + h + `","unbindable":"x"}`,
		"neither":              `{"id":"a:b","path":"p"}`,
		"no path":              `{"id":"a:b","hash":"` + h + `"}`,
		"a number id":          `{"id":1,"path":"p","hash":"` + h + `"}`,
		"a problem with extra": `{"problem":"p","detail":"d","id":"a:b"}`,
	} {
		if _, err := DecodeListing([]byte(line + "\n")); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	for name, out := range map[string]string{
		"two lines":      `{"binder":"a","version":1}` + "\n" + `{"binder":"a","version":1}`,
		"a bad name":     `{"binder":"A B","version":1}`,
		"version zero":   `{"binder":"a","version":0}`,
		"a string":       `{"binder":"a","version":"1"}`,
		"an extra key":   `{"binder":"a","version":1,"x":1}`,
		"nothing at all": ``,
	} {
		if _, err := DecodeDescribe([]byte(out)); err == nil {
			t.Errorf("describe, %s: decoded", name)
		}
	}
}

func TestTheContractRefusesBadEntries(t *testing.T) {
	for name, l := range map[string]*Listing{
		"an id without a kind": {Items: []Item{{ID: "slug", Path: "p", Hash: h}}},
		"an id with a space":   {Items: []Item{{ID: "file:a b", Path: "a b", Hash: h}}},
		"an id that climbs":    {Items: []Item{{ID: "file:../x", Path: "x", Hash: h}}},
		"a short hash":         {Items: []Item{{ID: "a:b", Path: "p", Hash: "sha256:ab"}}},
		"another algorithm":    {Items: []Item{{ID: "a:b", Path: "p", Hash: "md5:" + strings.Repeat("ab", 32)}}},
		"no reason":            {Items: []Item{{ID: "a:b", Path: "p"}}},
		"a newline reason":     {Items: []Item{{ID: "a:b", Path: "p", Unbindable: "a\nb"}}},
		"one id twice":         {Items: []Item{{ID: "a:b", Path: "p", Hash: h}, {ID: "a:b", Path: "q", Hash: h}}},
		"an empty problem":     {Problems: []Problem{{Problem: "", Detail: "x"}}},
	} {
		if errs := CheckListing(l); len(errs) == 0 {
			t.Errorf("%s: passes", name)
		}
	}
}

func TestLookup(t *testing.T) {
	l := &Listing{Items: []Item{
		{ID: "deliverable:step-one", Path: "a", Hash: h},
		{ID: "decision:0001", Path: "b", Hash: h},
		{ID: "thread:0001", Path: "c", Unbindable: "x"},
		{ID: "file:docs/plan.md", Path: "docs/plan.md", Hash: h},
	}}
	for ref, want := range map[string]string{
		"deliverable:step-one": "deliverable:step-one",
		"step-one":             "deliverable:step-one",
		"docs/plan.md":         "file:docs/plan.md",
	} {
		it, err := Lookup(l, ref)
		if err != nil || it.ID != want {
			t.Errorf("Lookup(%q) = %v, %v; want %s", ref, it, err, want)
		}
	}
	if _, err := Lookup(l, "0001"); err == nil || !strings.Contains(err.Error(), "decision:0001 or thread:0001") {
		t.Errorf("an ambiguous slug: %v", err)
	}
	for _, ref := range []string{"nothing", "deliverable:nothing", "decision:step-one"} {
		if _, err := Lookup(l, ref); !errors.Is(err, ErrNoEntry) {
			t.Errorf("Lookup(%q) = %v, want no entry", ref, err)
		}
	}
}
