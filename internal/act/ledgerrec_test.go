package act

import (
	"reflect"
	"strings"
	"testing"
)

// sealing is the record of a ledger writ 0.2.0 made, sealing one act and one
// pin that were on it.
func sealing() Ledger {
	return Ledger{
		V:          LedgerVersion,
		ID:         testLedger,
		At:         "2026-12-10T09:00:00Z",
		RecordedBy: "trusted-agent",
		Sealed: []string{
			"acts/2026/" + strings.Repeat("ab", 32) + ".json",
			"pins/" + strings.Repeat("cd", 32) + ".json",
		},
	}
}

// The signed bytes are fixed by the record alone, sorted as an act's are,
// the sealed paths a list in their order.
func TestALedgerRecordsBytesAreFixed(t *testing.T) {
	l := sealing()
	want := `{"at":"2026-12-10T09:00:00Z","id":"` + testLedger + `","recorded_by":"trusted-agent",` +
		`"sealed":["` + l.Sealed[0] + `","` + l.Sealed[1] + `"],"v":1}`
	if got := string(l.Canonical()); got != want {
		t.Fatalf("canonical bytes\n got %s\nwant %s", got, want)
	}
	l.Sealed = nil
	want = `{"at":"2026-12-10T09:00:00Z","id":"` + testLedger + `","recorded_by":"trusted-agent","sealed":[],"v":1}`
	if got := string(l.Canonical()); got != want {
		t.Fatalf("a new ledger's canonical bytes\n got %s\nwant %s", got, want)
	}
}

// A ledger record round-trips at its one path, one sealed path to a line, and
// nothing else parses.
func TestALedgerRecordRoundTripsAndNothingElseParses(t *testing.T) {
	empty := sealing()
	empty.Sealed = []string{}
	for _, l := range []Ledger{sealing(), empty} {
		r := LedgerRecord{Ledger: l, Sig: fakeSig()}
		file := string(r.File())
		got, err := ParseLedger(LedgerPath, r.File())
		if err != nil {
			t.Fatalf("ParseLedger: %v\n%s", err, file)
		}
		if !reflect.DeepEqual(got, r) {
			t.Fatalf("round trip changed the record:\n got %+v\nwant %+v", got, r)
		}
		for name, data := range map[string]string{
			"re-indented":      strings.ReplaceAll(file, "    ", "  "),
			"an extra key":     strings.Replace(file, `"v": 1`, `"v": 1, "x": 1`, 1),
			"no sealed list":   strings.Replace(file, `"sealed"`, `"seals"`, 1),
			"a sealed null":    strings.Replace(file, `"sealed": [`, `"sealed": null, "y": [`, 1),
			"another id":       strings.Replace(file, testLedger, strings.Repeat("2f", 31), 1),
			"another version":  strings.Replace(file, `"v": 1`, `"v": 2`, 1),
			"a string version": strings.Replace(file, `"v": 1`, `"v": "1"`, 1),
		} {
			if data == file {
				t.Fatalf("%s: the case changes nothing", name)
			}
			if _, err := ParseLedger(LedgerPath, []byte(data)); err == nil {
				t.Errorf("%s parsed", name)
			}
		}
		if _, err := ParseLedger("pins/"+strings.Repeat("0", 64)+".json", r.File()); err == nil {
			t.Error("a ledger record at another path parsed")
		}
	}
	file := string(LedgerRecord{Ledger: sealing(), Sig: fakeSig()}.File())
	if !strings.Contains(file, "    \"sealed\": [\n      \"acts/2026/") {
		t.Errorf("the sealed paths are not one to a line:\n%s", file)
	}
	if !strings.Contains(string(LedgerRecord{Ledger: empty, Sig: fakeSig()}.File()), `    "sealed": [],`) {
		t.Error("an empty seal is not rendered as []")
	}
}

func TestValidateRefusesWhatALedgerRecordCannotSay(t *testing.T) {
	for name, mutate := range map[string]func(*Ledger){
		"version 2":                       func(l *Ledger) { l.V = 2 },
		"a short id":                      func(l *Ledger) { l.ID = "1e1e" },
		"an id in capitals":               func(l *Ledger) { l.ID = strings.ToUpper(l.ID) },
		"a local time":                    func(l *Ledger) { l.At = "2026-12-10T09:00:00+01:00" },
		"a pattern principal":             func(l *Ledger) { l.RecordedBy = "agent-*" },
		"sealed out of order":             func(l *Ledger) { l.Sealed[0], l.Sealed[1] = l.Sealed[1], l.Sealed[0] },
		"a path sealed twice":             func(l *Ledger) { l.Sealed[1] = l.Sealed[0] },
		"a sealed file that is no record": func(l *Ledger) { l.Sealed[0] = "README.md" },
		"the ledger record sealed":        func(l *Ledger) { l.Sealed[1] = LedgerPath },
		"a sealed path that climbs":       func(l *Ledger) { l.Sealed[0] = "acts/../" + l.Sealed[0] },
	} {
		l := sealing()
		mutate(&l)
		if err := l.Validate(); err == nil {
			t.Errorf("%s validated", name)
		}
	}
	l := sealing()
	if !l.Seals(l.Sealed[1]) || l.Seals("acts/2026/"+strings.Repeat("ef", 32)+".json") {
		t.Error("Seals does not answer by the sealed list")
	}
	what, _ := Describe(LedgerPath, LedgerRecord{Ledger: l, Sig: fakeSig()}.File())
	if what != "the ledger record of ledger "+testLedger[:12]+", sealing 2 records, recorded by trusted-agent" {
		t.Errorf("a ledger record reads %q", what)
	}
}

// Every new ledger draws an id of its own.
func TestNewLedgerIDsAreFresh(t *testing.T) {
	a, b := NewLedgerID(), NewLedgerID()
	if a == b || !hexID.MatchString(a) || !hexID.MatchString(b) {
		t.Fatalf("ledger ids %q and %q", a, b)
	}
}
