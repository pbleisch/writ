package act

import (
	"reflect"
	"strings"
	"testing"
)

// recovery is a recovery set-aside of an act.
func recovery() Aside {
	return Aside{
		V:            AsideVersion,
		Ledger:       testLedger,
		Authority:    Recovery,
		Target:       "acts/2026/" + strings.Repeat("dc", 32) + ".json",
		TargetSHA256: "sha256:" + strings.Repeat("ab", 32),
		At:           "2026-12-08T09:00:00Z",
		By:           "Alex",
		RecordedBy:   "ledger-recovery",
		Words:        "this act was forged with the worker's key",
		Source:       "incident:2026-12-08-forged-act",
	}
}

// The signed bytes are fixed by the set-aside alone, sorted as an act's are,
// and a tool's set-aside carries the tool, its result and report in place of
// the person and their words.
func TestASetAsidesBytesAreFixed(t *testing.T) {
	a := recovery()
	want := `{"at":"2026-12-08T09:00:00Z","authority":"recovery","by":"Alex","ledger":"` + testLedger + `","recorded_by":"ledger-recovery",` +
		`"source":"incident:2026-12-08-forged-act","target":"` + a.Target + `","target_sha256":"` + a.TargetSHA256 + `",` +
		`"v":3,"words":"this act was forged with the worker's key"}`
	if got := string(a.Canonical()); got != want {
		t.Fatalf("canonical bytes\n got %s\nwant %s", got, want)
	}
	if a.Path() != "asides/2026/"+a.ID()+".json" {
		t.Errorf("path %s does not name the content", a.Path())
	}
	if a.Namespace() != RecoverNamespace {
		t.Errorf("a recovery set-aside is signed under %s", a.Namespace())
	}

	tool := recovery()
	tool.Authority, tool.By, tool.Words = Own, "", ""
	tool.Tool, tool.Result, tool.Report, tool.RecordedBy = "trivy 0.58.1", "the scan was of the wrong commit", "sha256:"+strings.Repeat("01", 32), "scanner"
	want = `{"at":"2026-12-08T09:00:00Z","authority":"own","ledger":"` + testLedger + `","recorded_by":"scanner","report":"` + tool.Report + `",` +
		`"result":"the scan was of the wrong commit","source":"incident:2026-12-08-forged-act","target":"` + tool.Target + `",` +
		`"target_sha256":"` + tool.TargetSHA256 + `","tool":"trivy 0.58.1","v":3}`
	if got := string(tool.Canonical()); got != want {
		t.Fatalf("a tool's canonical bytes\n got %s\nwant %s", got, want)
	}
	if tool.Namespace() != Namespace {
		t.Errorf("a set-aside by its own authority is signed under %s, not the acts' namespace", tool.Namespace())
	}

	// A set-aside writ 0.2.0 wrote, version 2, names no ledger, and its bytes
	// are still exactly the ones it signed.
	old := recovery()
	old.V, old.Ledger = AsideUnboundVersion, ""
	want = `{"at":"2026-12-08T09:00:00Z","authority":"recovery","by":"Alex","recorded_by":"ledger-recovery",` +
		`"source":"incident:2026-12-08-forged-act","target":"` + a.Target + `","target_sha256":"` + a.TargetSHA256 + `",` +
		`"v":2,"words":"this act was forged with the worker's key"}`
	if got := string(old.Canonical()); got != want {
		t.Fatalf("version 2 bytes\n got %s\nwant %s", got, want)
	}
	if old.Bound() || !a.Bound() {
		t.Error("Bound does not tell a set-aside that names its ledger from one that names none")
	}
}

// A file round-trips, and nothing else parses: another rendering, an unknown
// key, or another path.
func TestASetAsideFileRoundTripsAndNothingElseParses(t *testing.T) {
	for _, a := range []Aside{recovery(), func() Aside {
		t := recovery()
		t.Authority, t.By, t.Words, t.RecordedBy = Own, "", "", "scanner"
		t.Tool, t.Result, t.Report = "trivy 0.58.1", "wrong commit", "sha256:"+strings.Repeat("01", 32)
		return t
	}(), func() Aside {
		t := recovery()
		t.V, t.Ledger = AsideUnboundVersion, ""
		return t
	}()} {
		r := AsideRecord{Aside: a, Sig: fakeSig()}
		got, err := ParseAside(a.Path(), r.File())
		if err != nil {
			t.Fatalf("ParseAside: %v\n%s", err, r.File())
		}
		if !reflect.DeepEqual(got, r) {
			t.Errorf("round trip changed the record:\n got %+v\nwant %+v", got, r)
		}
		for name, data := range map[string]string{
			"re-indented":  strings.ReplaceAll(string(r.File()), "    ", "  "),
			"an extra key": strings.Replace(string(r.File()), `"v": `, `"x": 1, "v": `, 1),
		} {
			if _, err := ParseAside(a.Path(), []byte(data)); err == nil {
				t.Errorf("%s parsed", name)
			}
		}
		if _, err := ParseAside("asides/2026/"+strings.Repeat("0", 64)+".json", r.File()); err == nil {
			t.Error("a set-aside at another path parsed")
		}
	}
}

func TestValidateRefusesWhatASetAsideCannotSay(t *testing.T) {
	for name, mutate := range map[string]func(*Aside){
		"version 1":                 func(a *Aside) { a.V = 1 },
		"a later version":           func(a *Aside) { a.V = 4 },
		"no ledger":                 func(a *Aside) { a.Ledger = "" },
		"version 2 naming a ledger": func(a *Aside) { a.V = AsideUnboundVersion },
		"no authority":              func(a *Aside) { a.Authority = "" },
		"an unknown authority":      func(a *Aside) { a.Authority = "admin" },
		"no target":                 func(a *Aside) { a.Target = "" },
		"a target climbing out":     func(a *Aside) { a.Target = "acts/../../etc/passwd" },
		"an absolute target":        func(a *Aside) { a.Target = "/acts/x.json" },
		"a target with a newline":   func(a *Aside) { a.Target = "acts/x\n.json" },
		"a short digest":            func(a *Aside) { a.TargetSHA256 = "sha256:abc" },
		"a digest without sha256:":  func(a *Aside) { a.TargetSHA256 = strings.Repeat("ab", 32) },
		"a local time":              func(a *Aside) { a.At = "2026-12-08T09:00:00+01:00" },
		"no words":                  func(a *Aside) { a.Words = " " },
		"no person":                 func(a *Aside) { a.By = "" },
		"no source":                 func(a *Aside) { a.Source = "" },
		"a pattern principal":       func(a *Aside) { a.RecordedBy = "ledger-*" },
		"a person's with a result":  func(a *Aside) { a.Result = "clean" },
		"a recovery by a tool": func(a *Aside) {
			a.By, a.Words, a.Tool, a.Result, a.Report = "", "", "trivy", "x", "sha256:"+strings.Repeat("01", 32)
		},
		"its own authority over a pin": func(a *Aside) { a.Authority, a.Target = Own, "pins/"+strings.Repeat("ab", 32)+".json" },
	} {
		a := recovery()
		mutate(&a)
		if err := a.Validate(); err == nil {
			t.Errorf("%s validated", name)
		}
	}
	a := recovery()
	a.Target = "notes.txt"
	if err := a.Validate(); err != nil {
		t.Errorf("a recovery set-aside of a stray file was refused: %v", err)
	}
}

// Describe says what a file appears to be: a record writ wrote, or a mangled
// one read loosely, and never more than a hint.
func TestDescribeSaysWhatAFileAppearsToBe(t *testing.T) {
	rel := sample()
	rel.Kind, rel.Verb, rel.Hash, rel.Binder = Retire, Release, "", ""
	file := Record{Act: rel, Sig: fakeSig()}.File()

	what, entry := Describe(rel.Path(), file)
	if what != "a release of deliverable:feeder-step-one by Alex, recorded by trusted-agent" || entry != rel.Entry {
		t.Errorf("a release reads %q, %q", what, entry)
	}
	if !IsRelease(what) {
		t.Error("IsRelease does not know a release")
	}
	what, entry = Describe(rel.Path(), []byte(strings.ReplaceAll(string(file), "    ", "  ")))
	if !strings.HasPrefix(what, "not a record writ wrote; it reads as a release of deliverable:feeder-step-one") || entry != rel.Entry || !IsRelease(what) {
		t.Errorf("a mangled release reads %q, %q", what, entry)
	}
	g := sample()
	if what, _ := Describe(g.Path(), Record{Act: g, Sig: fakeSig()}.File()); what != "an approval of deliverable:feeder-step-one by Alex, recorded by trusted-agent" || IsRelease(what) {
		t.Errorf("an approval reads %q", what)
	}
	p := Pin{V: PinVersion, Ledger: testLedger, Binder: "corpus@1", At: "2026-12-08T09:00:00Z", RecordedBy: "trusted-agent"}
	if what, _ := Describe(p.Path(), PinRecord{Pin: p, Sig: fakeSig()}.File()); what != "a pin of binder corpus@1, recorded by trusted-agent" {
		t.Errorf("a pin reads %q", what)
	}
	if what, entry := Describe("notes.txt", []byte("hello")); what != "not a record writ reads" || entry != "" {
		t.Errorf("a stray file reads %q, %q", what, entry)
	}
}
