package ledger

import (
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/gitx"
	"github.com/pbleisch/writ/internal/rules"
	"github.com/pbleisch/writ/internal/signers"
)

// retiring is the world's signer list with key retired: its line marked, and
// its record set holding paths.
func (w *asideWorld) retiring(key string, paths ...string) *signers.Signers {
	w.t.Helper()
	if key == w.owner {
		// It signed the ledger record, which writ retire-key lists with the
		// rest of what it signed.
		paths = append(paths, act.LedgerPath)
	}
	k, err := os.ReadFile(key + ".pub")
	if err != nil {
		w.t.Fatal(err)
	}
	var lines []string
	for _, line := range []struct{ key, line string }{
		{w.owner, "trusted-agent %s"},
		{w.scanner, "scanner %s"},
		{w.rescue, `ledger-recovery namespaces="writ-recover@v1" %s`},
	} {
		pub, err := os.ReadFile(line.key + ".pub")
		if err != nil {
			w.t.Fatal(err)
		}
		l := strings.Replace(line.line, "%s", strings.TrimSpace(string(pub)), 1)
		if string(pub) == string(k) {
			name, rest, _ := strings.Cut(l, " ")
			if strings.HasPrefix(rest, "namespaces=") {
				opts, key, _ := strings.Cut(rest, " ")
				l = name + " " + opts + `,retired="k.records" ` + key
			} else {
				l = name + ` retired="k.records" ` + rest
			}
		}
		lines = append(lines, l)
	}
	s, err := signers.ParseSignersIn([]byte(strings.Join(lines, "\n")+"\n"),
		fstest.MapFS{"k.records": {Data: signers.FormatRecordSet([]string{"test"}, paths)}})
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// onTip puts every record the world holds on its tip, as Read would list it.
func (w *asideWorld) onTip() {
	w.l.Files = nil
	for p := range w.l.targets {
		w.l.Files = append(w.l.Files, gitx.TreeFile{Mode: "100644", Blob: act.FileSHA256(w.l.targets[p]), Path: p})
	}
}

func leftOutAt(l *Ledger, path string) string {
	for _, o := range l.LeftOut {
		if o.Path == path {
			return o.Detail
		}
	}
	return ""
}

func counted(l *Ledger, path string) bool {
	return slices.ContainsFunc(l.Records, func(r act.Record) bool { return r.Act.Path() == path })
}

// A retired key counts only for the records in its set. One outside it is
// left out, whatever it claims and whatever it is, with or without signer
// rules; it is never a problem, so the gate keeps answering.
func TestARetiredKeyCountsOnlyForItsRecordSet(t *testing.T) {
	w := newAsideWorld(t)
	before := w.act("deliverable:a", act.Approve, "trusted-agent", w.owner)
	after := w.act("deliverable:a", act.Release, "trusted-agent", w.owner)
	scan := w.act("deliverable:b", act.Approve, "scanner", w.scanner)
	w.onTip()
	signers := w.retiring(w.owner, before)
	r, err := rules.Parse([]byte("default trusted-agent scanner\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, trust := range []Trust{{Signers: signers}, {Signers: signers, Rules: r}} {
		l := w.admit(trust)
		if len(l.Problems) != 0 {
			t.Fatalf("problems: %v", l.Problems)
		}
		if !counted(l, before) || !counted(l, scan) || counted(l, after) {
			t.Errorf("counted %v", l.Records)
		}
		if why := leftOutAt(l, after); !strings.Contains(why, "the signer list retires") || !strings.Contains(why, "k.records") {
			t.Errorf("the release after retirement is left out as %q", why)
		}
	}
	// With nothing in the set, nothing the key signed counts.
	l := w.admit(Trust{Signers: w.retiring(w.owner)})
	if counted(l, before) || counted(l, after) || len(l.LeftOut) != 2 || len(l.Problems) != 0 {
		t.Errorf("an empty set: counted %v, left out %v, problems %v", l.Records, l.LeftOut, l.Problems)
	}
	// A forgery under a retired key's name is still a problem.
	forged := w.act("deliverable:a", act.Release, "trusted-agent", w.worker)
	w.onTip()
	l = w.admit(Trust{Signers: signers})
	if problemAt(l, forged) == "" {
		t.Errorf("a forgery of the retired key's principal is not a problem: left out %v", l.LeftOut)
	}
}

// A record set naming a record the tip does not hold is a problem: the set was
// listed at a verified tip, so the record was removed since, or never there.
// No set-aside clears it.
func TestARecordSetNamingAMissingRecordIsAProblem(t *testing.T) {
	w := newAsideWorld(t)
	kept := w.act("deliverable:a", act.Approve, "trusted-agent", w.owner)
	w.onTip()
	gone := "acts/2026/" + strings.Repeat("0d", 32) + ".json"
	notARecord := "README.md"
	l := w.admit(Trust{Signers: w.retiring(w.owner, kept, gone, notARecord)})
	for _, p := range []string{gone, notARecord} {
		if d := problemAt(l, p); !strings.Contains(d, "k.records") || !strings.Contains(d, "holds no such record") {
			t.Errorf("%s: problem %q", p, d)
		}
	}
	if problemAt(l, kept) != "" || !counted(l, kept) {
		t.Errorf("the record that is there: problem %q, counted %v", problemAt(l, kept), counted(l, kept))
	}
	// Without a signer list no key is retired, and nothing is missing.
	if l := w.admit(Trust{}); len(l.Problems) != 0 {
		t.Errorf("no signer list: problems %v", l.Problems)
	}
}

// The recovery key retires like any key: a recovery set-aside it signs after
// retirement is left out, and the problem it targets stays.
func TestARetiredRecoveryKeyNoLongerSetsAside(t *testing.T) {
	w := newAsideWorld(t)
	forged := w.act("decision:b", act.Ratify, "trusted-agent", w.worker)
	aside := w.aside(act.Recovery, forged, "ledger-recovery", w.rescue, "")
	w.onTip()
	l := w.admit(Trust{Signers: w.retiring(w.rescue)})
	if problemAt(l, forged) == "" || len(l.SetAside) != 0 || !strings.Contains(leftOutAt(l, aside), "retires") {
		t.Errorf("problems %v, set aside %v, left out %v", l.Problems, l.SetAside, l.LeftOut)
	}
	l = w.admit(Trust{Signers: w.retiring(w.rescue, aside)})
	if len(l.Problems) != 0 || !setAside(l, forged) {
		t.Errorf("a set-aside in the recovery key's set: problems %v, set aside %v", l.Problems, l.SetAside)
	}
}

// SignedBy lists every act, pin and set-aside the key signed, as read and
// before anything is sorted out, so a record set aside is listed too.
func TestSignedByListsEveryRecordOfAKey(t *testing.T) {
	w := newAsideWorld(t)
	p := act.Pin{V: act.PinVersion, Ledger: w.id, Binder: "corpus@1", At: "2026-12-06T00:00:00Z", RecordedBy: "trusted-agent"}
	w.l.Pins = append(w.l.Pins, act.PinRecord{Pin: p, Sig: w.sign(w.owner, act.Namespace, p.Canonical())})
	grant := w.act("deliverable:a", act.Approve, "trusted-agent", w.owner)
	w.act("deliverable:b", act.Approve, "scanner", w.scanner)
	own := w.aside(act.Own, grant, "trusted-agent", w.owner, "")
	w.aside(act.Recovery, grant, "ledger-recovery", w.rescue, "")
	pub, err := PublicKeyOf(w.owner)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{grant, own, p.Path(), act.LedgerPath}
	slices.Sort(want)
	if got := w.l.SignedBy(pub); !slices.Equal(got, want) {
		t.Errorf("SignedBy = %v, want %v", got, want)
	}
}
