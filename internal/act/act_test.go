package act

import (
	"reflect"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/sig"
)

// fakeSig is a well-formed envelope whose signature verifies under no key:
// what Parse needs, which checks a record's shape and not its signature.
func fakeSig() Sig {
	v := make([]byte, sig.MLDSA65.SignatureSize())
	for i := range v {
		v[i] = byte(i)
	}
	return Sig{Alg: sig.MLDSA65, Key: "sha256:" + strings.Repeat("e3", 32), Value: v}
}

// testLedger is the id of the ledger the samples were recorded on.
var testLedger = strings.Repeat("1e", 32)

// sample is a grant: it records its verb and its binder, and names its ledger.
func sample() Act {
	return Act{
		V:          Version,
		Ledger:     testLedger,
		Kind:       Grant,
		Verb:       Approve,
		Entry:      "deliverable:feeder-step-one",
		Hash:       "sha256:" + strings.Repeat("6a", 32),
		Binder:     "corpus@1",
		AtCommit:   strings.Repeat("5c", 20),
		At:         "2026-12-06T00:35:52Z",
		By:         "Alex",
		Words:      "yes, approve step 1 as written",
		Source:     "chat:feeder-step-one-approval",
		RecordedBy: "trusted-agent",
	}
}

// The signed bytes are fixed by the act alone: sorted keys, no whitespace,
// RFC 8785 escaping. A change here would invalidate every signature ever made.
func TestCanonicalBytesAreFixed(t *testing.T) {
	a := sample()
	a.Words = "quote \" backslash \\ newline \n tab \t bell \a é"
	want := `{"at":"2026-12-06T00:35:52Z","at_commit":"` + a.AtCommit + `","binder":"corpus@1","by":"Alex",` +
		`"entry":"deliverable:feeder-step-one","hash":"` + a.Hash + `","kind":"grant","ledger":"` + testLedger + `",` +
		`"recorded_by":"trusted-agent","source":"chat:feeder-step-one-approval","v":4,"verb":"approve",` +
		`"words":"quote \" backslash \\ newline \n tab \t bell \u0007 é"}`
	if got := string(a.Canonical()); got != want {
		t.Fatalf("canonical bytes\n got %s\nwant %s", got, want)
	}
	r := sample()
	r.Kind, r.Verb, r.Hash, r.Binder = Retire, Release, "", ""
	want = `{"at":"2026-12-06T00:35:52Z","at_commit":"` + r.AtCommit + `","by":"Alex",` +
		`"entry":"deliverable:feeder-step-one","kind":"retire","ledger":"` + testLedger + `",` +
		`"recorded_by":"trusted-agent","source":"chat:feeder-step-one-approval","v":4,"verb":"release",` +
		`"words":"yes, approve step 1 as written"}`
	if got := string(r.Canonical()); got != want {
		t.Fatalf("retire bytes\n got %s\nwant %s", got, want)
	}
	// An act writ 0.2.0 wrote, version 3, names no ledger, and its bytes are
	// still exactly the ones it signed.
	u := unbound()
	want = `{"at":"2026-12-06T00:35:52Z","at_commit":"` + u.AtCommit + `","binder":"corpus@1","by":"Alex",` +
		`"entry":"deliverable:feeder-step-one","hash":"` + u.Hash + `","kind":"grant",` +
		`"recorded_by":"trusted-agent","source":"chat:feeder-step-one-approval","v":3,"verb":"approve",` +
		`"words":"yes, approve step 1 as written"}`
	if got := string(u.Canonical()); got != want {
		t.Fatalf("version 3 bytes\n got %s\nwant %s", got, want)
	}
}

// unbound is the sample as writ 0.2.0 wrote it: version 3, naming no ledger.
func unbound() Act {
	a := sample()
	a.V, a.Ledger = UnboundVersion, ""
	return a
}

// Two acts that differ only in the ledger they name are two acts, at two
// paths, and only a version 3 act names none.
func TestAnActNamesItsLedger(t *testing.T) {
	a, b := sample(), sample()
	b.Ledger = strings.Repeat("2f", 32)
	if a.ID() == b.ID() || a.Path() == b.Path() {
		t.Fatal("acts on two ledgers share an id")
	}
	if !a.Bound() || unbound().Bound() {
		t.Error("Bound does not tell an act that names its ledger from one that names none")
	}
	r := Record{Act: unbound(), Sig: fakeSig()}
	got, err := Parse(r.Act.Path(), r.File())
	if err != nil {
		t.Fatalf("a version 3 act does not parse: %v\n%s", err, r.File())
	}
	if !reflect.DeepEqual(got, r) {
		t.Fatalf("a version 3 act changed in a round trip: %+v", got)
	}
	if strings.Contains(string(r.File()), `"ledger"`) {
		t.Errorf("a version 3 act names a ledger:\n%s", r.File())
	}
}

// A grant names its binder; a retire has none.
func TestBinderOf(t *testing.T) {
	a := sample()
	a.Binder = "files@1"
	if got := a.BinderOf(); got != "files@1" {
		t.Errorf("a grant's binder is %q", got)
	}
	a.Kind, a.Verb, a.Hash, a.Binder = Retire, Release, "", ""
	if got := a.BinderOf(); got != "" {
		t.Errorf("a retire's binder is %q", got)
	}
}

func TestIDAndPathNameTheContent(t *testing.T) {
	a := sample()
	b := sample()
	if a.ID() != b.ID() {
		t.Fatal("one act has two ids")
	}
	b.Words += "."
	if a.ID() == b.ID() {
		t.Fatal("two acts share an id")
	}
	if got := a.Path(); got != "acts/2026/"+a.ID()+".json" {
		t.Errorf("path = %s", got)
	}
}

func TestAFileRoundTripsAndNothingElseParses(t *testing.T) {
	r := Record{Act: sample(), Sig: fakeSig()}
	file := r.File()
	got, err := Parse(r.Act.Path(), file)
	if err != nil {
		t.Fatalf("Parse: %v\n%s", err, file)
	}
	if !reflect.DeepEqual(got, r) {
		t.Fatalf("round trip changed the record: %+v", got)
	}

	retire := sample()
	retire.Kind, retire.Verb, retire.Hash, retire.Binder = Retire, Release, "", ""
	rr := Record{Act: retire, Sig: r.Sig}
	if got, err := Parse(retire.Path(), rr.File()); err != nil {
		t.Fatalf("a retire did not round trip: %v\n%s", err, rr.File())
	} else if !reflect.DeepEqual(got, rr) {
		t.Fatalf("a retire changed in a round trip: %+v", got)
	}

	for _, tc := range []struct {
		name string
		path string
		data string
	}{
		{"another path", "acts/2025/" + r.ID() + ".json", string(file)},
		{"compact JSON", r.Act.Path(), `{"act":` + string(r.Act.Canonical()) + `,"sig":{"alg":"ml-dsa-65","key":"` + r.Sig.Key + `","value":"AAAA"}}`},
		{"an escaped é", r.Act.Path(), strings.Replace(string(file), "Alex", `Aléx`, 1)},
		{"an unknown key", r.Act.Path(), strings.Replace(string(file), `"at": `, `"extra": "x",`+"\n    "+`"at": `, 1)},
		{"a missing key", r.Act.Path(), strings.Replace(string(file), `    "by": "Alex",`+"\n", "", 1)},
		{"a string version", r.Act.Path(), strings.Replace(string(file), `"v": 4`, `"v": "4"`, 1)},
		{"a hash on a retire", retire.Path(), strings.Replace(string(file), `"kind": "grant"`, `"kind": "retire"`, 1)},
		{"version 3 naming a ledger", r.Act.Path(), strings.Replace(string(file), `"v": 4`, `"v": 3`, 1)},
		{"version 4 naming none", r.Act.Path(), strings.Replace(string(file), `    "ledger": "`+testLedger+`",`+"\n", "", 1)},
		{"another ledger", r.Act.Path(), strings.Replace(string(file), testLedger, strings.Repeat("2f", 32), 1)},
		{"version 2", r.Act.Path(), strings.Replace(string(file), `"v": 4`, `"v": 2`, 1)},
		{"version 1", r.Act.Path(), strings.Replace(string(file), `"v": 4`, `"v": 1`, 1)},
		{"trailing data", r.Act.Path(), string(file) + "{}"},
		{"not JSON", r.Act.Path(), "nope"},
	} {
		if _, err := Parse(tc.path, []byte(tc.data)); err == nil {
			t.Errorf("%s: parsed", tc.name)
		}
	}
}

func TestValidateRefusesWhatAnActCannotSay(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Act)
	}{
		{"no words", func(a *Act) { a.Words = "  " }},
		{"no source", func(a *Act) { a.Source = "" }},
		{"no person", func(a *Act) { a.By = "" }},
		{"a recorder that is not a principal", func(a *Act) { a.RecordedBy = "first mate" }},
		{"a short commit", func(a *Act) { a.AtCommit = "5c5b96d" }},
		{"a local time", func(a *Act) { a.At = "2026-12-06T00:35:52+01:00" }},
		{"fractional seconds", func(a *Act) { a.At = "2026-12-06T00:35:52.5Z" }},
		{"a bare slug", func(a *Act) { a.Entry = "feeder-step-one" }},
		{"a slug that climbs", func(a *Act) { a.Entry = "file:docs/../../etc" }},
		{"a short hash", func(a *Act) { a.Hash = "sha256:6a65" }},
		{"no binder", func(a *Act) { a.Binder = "" }},
		{"a binder with no version", func(a *Act) { a.Binder = "corpus" }},
		{"no verb", func(a *Act) { a.Verb = "" }},
		{"a verb writ does not have", func(a *Act) { a.Verb = "accept" }},
		{"a grant made by release", func(a *Act) { a.Verb = Release }},
		{"another kind", func(a *Act) { a.Kind = "ratified" }},
		{"version 2", func(a *Act) { a.V = 2 }},
		{"version 1", func(a *Act) { a.V = 1 }},
		{"a later version", func(a *Act) { a.V = 5 }},
		{"no ledger", func(a *Act) { a.Ledger = "" }},
		{"a short ledger id", func(a *Act) { a.Ledger = "1e1e" }},
		{"an uppercase ledger id", func(a *Act) { a.Ledger = strings.Repeat("1E", 32) }},
		{"version 3 naming a ledger", func(a *Act) { a.V = UnboundVersion }},
		{"a source with a newline", func(a *Act) { a.Source = "a\nb" }},
	} {
		a := sample()
		tc.edit(&a)
		if err := a.Validate(); err == nil {
			t.Errorf("%s: valid", tc.name)
		}
	}
	if err := sample().Validate(); err != nil {
		t.Fatalf("the sample is invalid: %v", err)
	}
	retire := sample()
	retire.Kind, retire.Verb, retire.Hash, retire.Binder = Retire, Approve, "", ""
	if err := retire.Validate(); err == nil {
		t.Error("a retire made by approve is valid")
	}
	path := sample()
	path.Entry = "file:docs/plans/search.md"
	if err := path.Validate(); err != nil {
		t.Errorf("a slug that names a path is refused: %v", err)
	}
}

// tool is a tool's grant: the tool, its result and its report in place of a
// person and their words.
func tool() Act {
	a := sample()
	a.Verb, a.Entry, a.By, a.Words, a.RecordedBy = Ratify, "scan:9f3c2e1", "", "", "scanner"
	a.Tool, a.Result, a.Report = "trivy 0.58.1", "clean: 0 findings", "sha256:"+strings.Repeat("7b", 32)
	a.Source = "ci:scans/9f3c2e1.json"
	return a
}

// A tool's act has its own keys, sorted like any act's, and they are the
// bytes its signature covers.
func TestAToolActsBytesAreFixed(t *testing.T) {
	a := tool()
	want := `{"at":"2026-12-06T00:35:52Z","at_commit":"` + a.AtCommit + `","binder":"corpus@1",` +
		`"entry":"scan:9f3c2e1","hash":"` + a.Hash + `","kind":"grant","ledger":"` + testLedger + `","recorded_by":"scanner",` +
		`"report":"` + a.Report + `","result":"clean: 0 findings","source":"ci:scans/9f3c2e1.json",` +
		`"tool":"trivy 0.58.1","v":4,"verb":"ratify"}`
	if got := string(a.Canonical()); got != want {
		t.Fatalf("a tool's canonical bytes\n got %s\nwant %s", got, want)
	}
	r := tool()
	r.Kind, r.Verb, r.Hash, r.Binder = Retire, Release, "", ""
	want = `{"at":"2026-12-06T00:35:52Z","at_commit":"` + r.AtCommit + `","entry":"scan:9f3c2e1","kind":"retire",` +
		`"ledger":"` + testLedger + `","recorded_by":"scanner","report":"` + r.Report + `","result":"clean: 0 findings",` +
		`"source":"ci:scans/9f3c2e1.json","tool":"trivy 0.58.1","v":4,"verb":"release"}`
	if got := string(r.Canonical()); got != want {
		t.Fatalf("a tool's retire bytes\n got %s\nwant %s", got, want)
	}
	if !a.IsTool() || sample().IsTool() {
		t.Error("IsTool does not tell a tool's act from a person's")
	}
	if got := a.Who(); got != "tool trivy 0.58.1" {
		t.Errorf("Who = %q", got)
	}
}

func TestAToolActRoundTripsAndKeepsItsShape(t *testing.T) {
	sig := fakeSig()
	retire := tool()
	retire.Kind, retire.Verb, retire.Hash, retire.Binder = Retire, Release, "", ""
	for name, a := range map[string]Act{"a tool's grant": tool(), "a tool's retire": retire} {
		r := Record{Act: a, Sig: sig}
		got, err := Parse(a.Path(), r.File())
		if err != nil {
			t.Fatalf("%s did not round trip: %v\n%s", name, err, r.File())
		}
		if !reflect.DeepEqual(got, r) {
			t.Fatalf("%s changed in a round trip: %+v", name, got)
		}
	}
	file := string(Record{Act: tool(), Sig: sig}.File())
	path := tool().Path()
	for _, tc := range []struct{ name, data string }{
		{"words on a tool's act", strings.Replace(file, `"tool": `, `"words": "w",`+"\n    "+`"tool": `, 1)},
		{"a person on a tool's act", strings.Replace(file, `"entry": `, `"by": "Alex",`+"\n    "+`"entry": `, 1)},
		{"no report", strings.Replace(file, `    "report": "sha256:`+strings.Repeat("7b", 32)+`",`+"\n", "", 1)},
		{"no result", strings.Replace(file, `    "result": "clean: 0 findings",`+"\n", "", 1)},
		{"an empty tool", strings.Replace(file, `"tool": "trivy 0.58.1"`, `"tool": ""`, 1)},
	} {
		if _, err := Parse(path, []byte(tc.data)); err == nil {
			t.Errorf("%s: parsed", tc.name)
		}
	}
}

// A tool's act never carries a person's words, and a person's act never a
// tool's result: neither can pass for the other.
func TestValidateKeepsToolsAndPeopleApart(t *testing.T) {
	if err := tool().Validate(); err != nil {
		t.Fatalf("the tool sample is invalid: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Act)
	}{
		{"no result", func(a *Act) { a.Result = " " }},
		{"a two-line result", func(a *Act) { a.Result = "clean\nreally" }},
		{"no report", func(a *Act) { a.Report = "" }},
		{"a report that is not a digest", func(a *Act) { a.Report = "report.json" }},
		{"no source", func(a *Act) { a.Source = "" }},
		{"words", func(a *Act) { a.Words = "looks fine to me" }},
		{"a person", func(a *Act) { a.By = "Alex" }},
		{"version 2", func(a *Act) { a.V = 2 }},
	} {
		a := tool()
		tc.edit(&a)
		if err := a.Validate(); err == nil {
			t.Errorf("a tool's act with %s: valid", tc.name)
		}
	}
	a := sample()
	a.Result = "clean"
	if err := a.Validate(); err == nil {
		t.Error("a person's act with a tool's result is valid")
	}
	a = sample()
	a.Report = tool().Report
	if err := a.Validate(); err == nil {
		t.Error("a person's act with a tool's report is valid")
	}
}
