package act

import (
	"strings"
	"testing"
)

// sample is a version 2 grant: it records its verb and its binder.
func sample() Act {
	return Act{
		V:          Version,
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

// legacy is a version 1 grant, as the first writ wrote it: no verb, and norm
// 1 where a version 2 act names its binder.
func legacy() Act {
	a := sample()
	a.V, a.Verb, a.Binder, a.Norm = Legacy, "", "", 1
	return a
}

// The signed bytes are fixed by the act alone: sorted keys, no whitespace,
// RFC 8785 escaping. A change here would invalidate every signature ever made,
// so a version 1 act's bytes are exactly what the first writ signed.
func TestCanonicalBytesAreFixed(t *testing.T) {
	a := legacy()
	a.Words = "quote \" backslash \\ newline \n tab \t bell \a é"
	want := `{"at":"2026-12-06T00:35:52Z","at_commit":"` + a.AtCommit + `","by":"Alex",` +
		`"entry":"deliverable:feeder-step-one","hash":"` + a.Hash + `","kind":"grant","norm":1,` +
		`"recorded_by":"trusted-agent","source":"chat:feeder-step-one-approval","v":1,` +
		`"words":"quote \" backslash \\ newline \n tab \t bell \u0007 é"}`
	if got := string(a.Canonical()); got != want {
		t.Fatalf("canonical bytes\n got %s\nwant %s", got, want)
	}

	b := legacy()
	b.Kind, b.Hash, b.Norm = Retire, "", 0
	if strings.Contains(string(b.Canonical()), "hash") || strings.Contains(string(b.Canonical()), "norm") {
		t.Errorf("a retire carries a hash: %s", b.Canonical())
	}

	v2 := sample()
	want = `{"at":"2026-12-06T00:35:52Z","at_commit":"` + v2.AtCommit + `","binder":"corpus@1","by":"Alex",` +
		`"entry":"deliverable:feeder-step-one","hash":"` + v2.Hash + `","kind":"grant",` +
		`"recorded_by":"trusted-agent","source":"chat:feeder-step-one-approval","v":2,"verb":"approve",` +
		`"words":"yes, approve step 1 as written"}`
	if got := string(v2.Canonical()); got != want {
		t.Fatalf("version 2 canonical bytes\n got %s\nwant %s", got, want)
	}
	r := sample()
	r.Kind, r.Verb, r.Hash, r.Binder = Retire, Release, "", ""
	want = `{"at":"2026-12-06T00:35:52Z","at_commit":"` + r.AtCommit + `","by":"Alex",` +
		`"entry":"deliverable:feeder-step-one","kind":"retire",` +
		`"recorded_by":"trusted-agent","source":"chat:feeder-step-one-approval","v":2,"verb":"release",` +
		`"words":"yes, approve step 1 as written"}`
	if got := string(r.Canonical()); got != want {
		t.Fatalf("version 2 retire bytes\n got %s\nwant %s", got, want)
	}
}

// A version 1 grant was hashed by corpus@1; a version 2 grant names its
// binder; a retire has none.
func TestBinderOf(t *testing.T) {
	if got := legacy().BinderOf(); got != "corpus@1" {
		t.Errorf("a version 1 grant's binder is %q", got)
	}
	a := sample()
	a.Binder = "files@1"
	if got := a.BinderOf(); got != "files@1" {
		t.Errorf("a version 2 grant's binder is %q", got)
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
	r := Record{Act: sample(), Sig: "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"}
	file := r.File()
	got, err := Parse(r.Act.Path(), file)
	if err != nil {
		t.Fatalf("Parse: %v\n%s", err, file)
	}
	if got != r {
		t.Fatalf("round trip changed the record: %+v", got)
	}

	retire := sample()
	retire.Kind, retire.Verb, retire.Hash, retire.Binder = Retire, Release, "", ""
	old := legacy()
	oldRetire := legacy()
	oldRetire.Kind, oldRetire.Hash, oldRetire.Norm = Retire, "", 0
	for name, a := range map[string]Act{"a retire": retire, "a version 1 grant": old, "a version 1 retire": oldRetire} {
		rr := Record{Act: a, Sig: r.Sig}
		got, err := Parse(a.Path(), rr.File())
		if err != nil {
			t.Fatalf("%s did not round trip: %v\n%s", name, err, rr.File())
		}
		if got != rr {
			t.Fatalf("%s changed in a round trip: %+v", name, got)
		}
	}
	oldFile := string(Record{Act: old, Sig: r.Sig}.File())

	for _, tc := range []struct {
		name string
		path string
		data string
	}{
		{"another path", "acts/2025/" + r.ID() + ".json", string(file)},
		{"compact JSON", r.Act.Path(), `{"act":` + string(r.Act.Canonical()) + `,"sig":"x"}`},
		{"an escaped é", r.Act.Path(), strings.Replace(string(file), "Alex", `Aléx`, 1)},
		{"an unknown key", r.Act.Path(), strings.Replace(string(file), `"at": `, `"extra": "x",`+"\n    "+`"at": `, 1)},
		{"a missing key", r.Act.Path(), strings.Replace(string(file), `    "by": "Alex",`+"\n", "", 1)},
		{"a string version", r.Act.Path(), strings.Replace(string(file), `"v": 2`, `"v": "2"`, 1)},
		{"a hash on a retire", retire.Path(), strings.Replace(string(file), `"kind": "grant"`, `"kind": "retire"`, 1)},
		{"a version 1 act claiming version 2", old.Path(), strings.Replace(oldFile, `"v": 1`, `"v": 2`, 1)},
		{"a version 2 act claiming version 1", r.Act.Path(), strings.Replace(string(file), `"v": 2`, `"v": 1`, 1)},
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
		{"a norm", func(a *Act) { a.Norm = 1 }},
		{"no binder", func(a *Act) { a.Binder = "" }},
		{"a binder with no version", func(a *Act) { a.Binder = "corpus" }},
		{"no verb", func(a *Act) { a.Verb = "" }},
		{"a verb writ does not have", func(a *Act) { a.Verb = "accept" }},
		{"a grant made by release", func(a *Act) { a.Verb = Release }},
		{"another kind", func(a *Act) { a.Kind = "ratified" }},
		{"another version", func(a *Act) { a.V = 3 }},
		{"a source with a newline", func(a *Act) { a.Source = "a\nb" }},
	} {
		a := sample()
		tc.edit(&a)
		if err := a.Validate(); err == nil {
			t.Errorf("%s: valid", tc.name)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*Act)
	}{
		{"another norm", func(a *Act) { a.Norm = 2 }},
		{"a verb", func(a *Act) { a.Verb = Approve }},
		{"a binder", func(a *Act) { a.Binder = "corpus@1" }},
	} {
		a := legacy()
		tc.edit(&a)
		if err := a.Validate(); err == nil {
			t.Errorf("version 1, %s: valid", tc.name)
		}
	}
	for name, a := range map[string]Act{"the sample": sample(), "the version 1 sample": legacy()} {
		if err := a.Validate(); err != nil {
			t.Fatalf("%s is invalid: %v", name, err)
		}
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
		`"entry":"scan:9f3c2e1","hash":"` + a.Hash + `","kind":"grant","recorded_by":"scanner",` +
		`"report":"` + a.Report + `","result":"clean: 0 findings","source":"ci:scans/9f3c2e1.json",` +
		`"tool":"trivy 0.58.1","v":2,"verb":"ratify"}`
	if got := string(a.Canonical()); got != want {
		t.Fatalf("a tool's canonical bytes\n got %s\nwant %s", got, want)
	}
	r := tool()
	r.Kind, r.Verb, r.Hash, r.Binder = Retire, Release, "", ""
	want = `{"at":"2026-12-06T00:35:52Z","at_commit":"` + r.AtCommit + `","entry":"scan:9f3c2e1","kind":"retire",` +
		`"recorded_by":"scanner","report":"` + r.Report + `","result":"clean: 0 findings",` +
		`"source":"ci:scans/9f3c2e1.json","tool":"trivy 0.58.1","v":2,"verb":"release"}`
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
	sig := "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"
	retire := tool()
	retire.Kind, retire.Verb, retire.Hash, retire.Binder = Retire, Release, "", ""
	for name, a := range map[string]Act{"a tool's grant": tool(), "a tool's retire": retire} {
		r := Record{Act: a, Sig: sig}
		got, err := Parse(a.Path(), r.File())
		if err != nil {
			t.Fatalf("%s did not round trip: %v\n%s", name, err, r.File())
		}
		if got != r {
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
		{"version 1", func(a *Act) { a.V, a.Verb, a.Binder, a.Norm = Legacy, "", "", 1 }},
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
