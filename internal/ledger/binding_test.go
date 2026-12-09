package ledger

import (
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/rules"
)

// elsewhere puts a record on the world as another ledger would have it: an
// act, pin or set-aside signed by the owner's key, naming another ledger's id.
func (w *asideWorld) elsewhere() (actPath, pinPath, asidePath string) {
	w.t.Helper()
	other := act.NewLedgerID()
	a := act.Act{V: act.Version, Ledger: other, Verb: act.Release, Kind: act.Retire, Entry: "deliverable:a",
		AtCommit: strings.Repeat("5c", 20), At: "2026-12-06T00:36:00Z", By: "Alex", RecordedBy: "trusted-agent",
		Words: "drop it", Source: "chat:elsewhere"}
	rec := act.Record{Act: a, Sig: w.sign(w.owner, act.Namespace, a.Canonical())}
	w.l.Records = append(w.l.Records, rec)
	w.l.targets[a.Path()] = rec.File()

	p := act.Pin{V: act.PinVersion, Ledger: other, Binder: "files@1", At: "2026-12-07T00:00:00Z", RecordedBy: "trusted-agent"}
	pin := act.PinRecord{Pin: p, Sig: w.sign(w.owner, act.Namespace, p.Canonical())}
	w.l.Pins = append(w.l.Pins, pin)
	w.l.targets[p.Path()] = pin.File()

	s := act.Aside{V: act.AsideVersion, Ledger: other, Authority: act.Recovery, Target: a.Path(),
		TargetSHA256: act.FileSHA256(rec.File()), At: "2026-12-08T09:00:00Z", By: "Alex",
		RecordedBy: "ledger-recovery", Words: "set it aside", Source: "incident:elsewhere"}
	aside := act.AsideRecord{Aside: s, Sig: w.sign(w.rescue, s.Namespace(), s.Canonical())}
	w.l.Asides = append(w.l.Asides, aside)
	w.l.targets[s.Path()] = aside.File()
	return a.Path(), p.Path(), s.Path()
}

// A record naming another ledger counts for nothing here, whoever signed it:
// an act, a pin and a set-aside, each signed by a key the list holds for the
// name it was signed as, are left out as from another ledger, with or
// without rules. They are no problem, so the gate keeps answering; the
// ledger's own records count as before.
func TestARecordFromAnotherLedgerIsLeftOut(t *testing.T) {
	w := newAsideWorld(t)
	mine := w.act("deliverable:a", act.Approve, "trusted-agent", w.owner)
	release, pin, aside := w.elsewhere()
	w.onTip()
	r, err := rules.Parse([]byte("default trusted-agent\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, trust := range []Trust{{}, {Signers: w.signers}, {Signers: w.signers, Rules: r}} {
		l := w.admit(trust)
		if len(l.Problems) != 0 || !counted(l, mine) || len(l.Records) != 1 || len(l.Pins) != 0 || len(l.SetAside) != 0 {
			t.Fatalf("problems %v, records %v, pins %v, set aside %v", l.Problems, l.Records, l.Pins, l.SetAside)
		}
		if l.Binder().String() != "corpus@1" {
			t.Errorf("a pin from another ledger pins %s", l.Binder())
		}
		for _, p := range []string{release, pin, aside} {
			why := leftOutAt(l, p)
			if !strings.Contains(why, "recorded on ledger ") || !strings.Contains(why, "this is ledger "+w.id[:12]) {
				t.Errorf("%s is left out as %q", p, why)
			}
		}
		for _, o := range l.LeftOut {
			if !o.Foreign {
				t.Errorf("%s is not marked as from another ledger", o.Path)
			}
		}
	}
	// A forgery is a forgery, whichever ledger it names.
	a := act.Act{V: act.Version, Ledger: act.NewLedgerID(), Verb: act.Approve, Kind: act.Grant, Entry: "deliverable:a",
		Hash: "sha256:" + strings.Repeat("6a", 32), Binder: "corpus@1", AtCommit: strings.Repeat("5c", 20),
		At: "2026-12-06T00:37:00Z", By: "Alex", RecordedBy: "trusted-agent", Words: "yes", Source: "chat:forged"}
	w.l.Records = append(w.l.Records, act.Record{Act: a, Sig: w.sign(w.worker, act.Namespace, a.Canonical())})
	if l := w.admit(Trust{Signers: w.signers}); !strings.Contains(problemAt(l, a.Path()), "not on the signer list") {
		t.Errorf("a forged act naming another ledger is not a problem: problems %v, left out %v", l.Problems, l.LeftOut)
	}
}

// A record writ 0.2.0 made names no ledger: it counts only where the ledger
// record seals it, and a sealed record the tip lacks is a problem.
func TestARecordFrom020CountsOnlyWhereSealed(t *testing.T) {
	w := newAsideWorld(t)
	old := func(entry string) string {
		a := act.Act{V: act.UnboundVersion, Verb: act.Approve, Kind: act.Grant, Entry: entry, Hash: "sha256:" + strings.Repeat("6a", 32),
			Binder: "corpus@1", AtCommit: strings.Repeat("5c", 20), At: "2026-12-05T00:00:00Z", By: "Alex",
			RecordedBy: "trusted-agent", Words: "yes", Source: "chat:" + entry}
		rec := act.Record{Act: a, Sig: w.sign(w.owner, act.Namespace, a.Canonical())}
		w.l.Records = append(w.l.Records, rec)
		w.l.targets[a.Path()] = rec.File()
		return a.Path()
	}
	sealed, unsealed := old("deliverable:a"), old("deliverable:b")
	gone := "acts/2026/" + strings.Repeat("0d", 32) + ".json"
	self := w.l.LedgerRecord.Ledger
	self.Sealed = []string{sealed, gone}
	if self.Sealed[0] > self.Sealed[1] {
		self.Sealed[0], self.Sealed[1] = self.Sealed[1], self.Sealed[0]
	}
	rec := act.LedgerRecord{Ledger: self, Sig: w.sign(w.owner, act.Namespace, self.Canonical())}
	w.l.LedgerRecord = &rec
	w.l.targets[act.LedgerPath] = rec.File()
	w.onTip()

	l := w.admit(Trust{Signers: w.signers})
	if !counted(l, sealed) || counted(l, unsealed) {
		t.Errorf("counted %v", l.Records)
	}
	if why := leftOutAt(l, unsealed); !strings.Contains(why, "does not seal it") {
		t.Errorf("an unsealed record from writ 0.2.0 is left out as %q", why)
	}
	if d := problemAt(l, gone); !strings.Contains(d, "the ledger record seals it, and the ledger holds no such record") {
		t.Errorf("a sealed record the tip lacks: problem %q", d)
	}
}

// A ledger with no ledger record, as writ 0.2.0 made one, fails verification
// for every reader, and says how to seal it; a ledger record no signer the
// reader trusts made counts for nothing, and fails it too.
func TestALedgerWithoutItsRecordFails(t *testing.T) {
	w := newAsideWorld(t)
	w.act("deliverable:a", act.Approve, "trusted-agent", w.owner)
	self := w.l.LedgerRecord
	w.l.LedgerRecord = nil
	delete(w.l.targets, act.LedgerPath)
	w.onTip()
	for _, trust := range []Trust{{}, {Signers: w.signers}} {
		l := w.admit(trust)
		if d := problemAt(l, act.LedgerPath); !strings.Contains(d, "has no ledger record") || !strings.Contains(d, "writ init again") {
			t.Errorf("no ledger record: problems %v", l.Problems)
		}
		if l.ID() != "" {
			t.Errorf("a ledger with no record has id %q", l.ID())
		}
	}

	w.l.LedgerRecord = self
	w.l.targets[act.LedgerPath] = self.File()
	w.onTip()
	r, err := rules.Parse([]byte("default trusted-agent scanner\npin scanner\n"))
	if err != nil {
		t.Fatal(err)
	}
	l := w.admit(Trust{Signers: w.signers, Rules: r})
	if d := problemAt(l, act.LedgerPath); !strings.Contains(d, "leaves the ledger record out") || !strings.Contains(d, "do not let trusted-agent pin") {
		t.Errorf("a ledger record the rules leave out: problems %v", l.Problems)
	}
	if l := w.admit(Trust{Signers: w.signers}); l.ID() != w.id || len(l.Problems) != 0 {
		t.Errorf("the ledger record counts: id %q, problems %v", l.ID(), l.Problems)
	}
}

// The counted ledger record is never set aside: it says which ledger this
// is, and nothing could replace it.
func TestRecoveryNeverTakesOutTheLedgerRecord(t *testing.T) {
	w := newAsideWorld(t)
	on := w.aside(act.Recovery, act.LedgerPath, "ledger-recovery", w.rescue, "")
	w.onTip()
	l := w.admit(Trust{Signers: w.signers})
	if !strings.Contains(problemAt(l, on), "counted ledger record") || l.ID() != w.id || len(l.SetAside) != 0 {
		t.Errorf("the ledger record was set aside: problems %v, set aside %v", l.Problems, l.SetAside)
	}
}
