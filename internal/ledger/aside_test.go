package ledger

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/rules"
	"github.com/pbleisch/writ/internal/sig"
	"github.com/pbleisch/writ/internal/signers"
)

// asideWorld is a ledger read into memory, with the keys to sign onto it: the
// owner's agent, a scanner, the recovery key and a worker nobody lists. The
// owner's agent made the ledger, so its key signs the ledger record, whose id
// every record put on the world names.
type asideWorld struct {
	t                              *testing.T
	owner, scanner, rescue, worker string
	signers                        *signers.Signers
	l                              *Ledger
	id                             string
}

func newAsideWorld(t *testing.T) *asideWorld {
	t.Helper()
	dir := t.TempDir()
	w := &asideWorld{t: t, l: &Ledger{targets: map[string][]byte{}}}
	var lines []string
	for _, k := range []struct {
		key    *string
		name   string
		alg    sig.Algorithm
		listed string
	}{
		{&w.owner, "trusted-agent", sig.MLDSA65, "trusted-agent %s"},
		{&w.scanner, "scanner", sig.MLDSA65, "scanner %s"},
		{&w.rescue, "ledger-recovery", sig.SLHDSASHA2128s, `ledger-recovery namespaces="writ-recover@v1" %s`},
		{&w.worker, "worker", sig.MLDSA65, ""},
	} {
		p := filepath.Join(dir, k.name)
		keygen(t, k.alg, p)
		*k.key = p
		if k.listed != "" {
			pub, err := os.ReadFile(p + ".pub")
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, strings.Replace(k.listed, "%s", strings.TrimSpace(string(pub)), 1))
		}
	}
	s, err := signers.ParseSigners([]byte(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	w.signers = s
	self := act.Ledger{V: act.LedgerVersion, ID: act.NewLedgerID(), At: "2026-12-06T00:00:00Z", RecordedBy: "trusted-agent"}
	rec := act.LedgerRecord{Ledger: self, Sig: w.sign(w.owner, act.Namespace, self.Canonical())}
	w.l.LedgerRecord, w.id = &rec, self.ID
	w.l.targets[act.LedgerPath] = rec.File()
	return w
}

// keygen writes a new private key file of alg at path, and its public key
// file beside it, as writ keygen does.
func keygen(t *testing.T, alg sig.Algorithm, path string) {
	t.Helper()
	k, err := sig.GenerateKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	if err := sig.WritePrivateKeyFile(path, k); err != nil {
		t.Fatal(err)
	}
	if err := sig.WritePublicKeyFile(path+".pub", k.Public()); err != nil {
		t.Fatal(err)
	}
}

func (w *asideWorld) sign(key, namespace string, data []byte) act.Sig {
	w.t.Helper()
	k, err := SigningKey(key)
	if err != nil {
		w.t.Fatal(err)
	}
	s, err := Sign(k, namespace, data)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// grant puts an act on the ledger, signed by key, and returns its path.
func (w *asideWorld) act(entry, verb, principal, key string) string {
	w.t.Helper()
	a := act.Act{V: act.Version, Ledger: w.id, Verb: verb, Kind: act.KindOf(verb), Entry: entry, AtCommit: strings.Repeat("5c", 20),
		At: "2026-12-06T00:35:5" + string(rune('0'+len(w.l.Records))) + "Z", By: "Alex", RecordedBy: principal,
		Words: "yes", Source: "chat:" + entry}
	if a.Kind == act.Grant {
		a.Hash, a.Binder = "sha256:"+strings.Repeat("6a", 32), "corpus@1"
	}
	rec := act.Record{Act: a, Sig: w.sign(key, act.Namespace, a.Canonical())}
	w.l.Records = append(w.l.Records, rec)
	w.l.targets[a.Path()] = rec.File()
	return a.Path()
}

// aside puts a set-aside of target on the ledger, naming the bytes it holds
// unless sum is given, and returns its path.
func (w *asideWorld) aside(authority, target, principal, key, sum string) string {
	w.t.Helper()
	if sum == "" {
		sum = act.FileSHA256(w.l.targets[target])
	}
	a := act.Aside{V: act.AsideVersion, Ledger: w.id, Authority: authority, Target: target, TargetSHA256: sum,
		At: "2026-12-08T09:00:00Z", By: "Alex", RecordedBy: principal, Words: "set it aside, " + filepath.Base(key), Source: "incident:1"}
	rec := act.AsideRecord{Aside: a, Sig: w.sign(key, a.Namespace(), a.Canonical())}
	w.l.Asides = append(w.l.Asides, rec)
	w.l.targets[a.Path()] = rec.File()
	return a.Path()
}

func (w *asideWorld) admit(t Trust) *Ledger {
	w.t.Helper()
	l := w.l.Clone()
	l.Admit(t)
	return l
}

func problemAt(l *Ledger, path string) string {
	for _, p := range l.Problems {
		if p.Path == path {
			return p.Detail
		}
	}
	return ""
}

func setAside(l *Ledger, path string) bool {
	for _, s := range l.SetAside {
		if s.Path == path {
			return true
		}
	}
	return false
}

// Who may set aside what: a signer only its own counted grant; the recovery
// key anything but a counted pin or a counted set-aside. A set-aside that
// breaks a rule is a problem, and takes nothing out.
func TestWhoMaySetAsideWhat(t *testing.T) {
	w := newAsideWorld(t)
	trust := Trust{Signers: w.signers}
	mine := w.act("deliverable:a", act.Approve, "trusted-agent", w.owner)
	forged := w.act("decision:b", act.Ratify, "trusted-agent", w.worker)
	release := w.act("deliverable:c", act.Release, "trusted-agent", w.owner)

	cases := []struct {
		name   string
		aside  func() string
		target string
		want   string // "" when it counts
	}{
		{"the owner's own grant", func() string { return w.aside(act.Own, mine, "trusted-agent", w.owner, "") }, mine, ""},
		{"a forged act, by recovery", func() string { return w.aside(act.Recovery, forged, "ledger-recovery", w.rescue, "") }, forged, ""},
		{"a release, by recovery", func() string { return w.aside(act.Recovery, release, "ledger-recovery", w.rescue, "") }, release, ""},
		{"a forged act, by the owner", func() string { return w.aside(act.Own, forged, "trusted-agent", w.owner, "") }, forged, "not an act this reader counts"},
		{"a release, by the owner", func() string { return w.aside(act.Own, release, "trusted-agent", w.owner, "") }, release, "is a release"},
		{"another signer's grant, by its own authority", func() string { return w.aside(act.Own, mine, "scanner", w.scanner, "") }, mine, "not scanner"},
		{"a recovery record signed by the owner's key", func() string { return w.aside(act.Recovery, forged, "trusted-agent", w.owner, "") }, forged, "by name"},
		{"other bytes than the file holds", func() string {
			return w.aside(act.Recovery, forged, "ledger-recovery", w.rescue, act.FileSHA256([]byte("other")))
		}, forged, "holds other bytes"},
		{"a file not on the ledger", func() string {
			return w.aside(act.Recovery, "notes.txt", "ledger-recovery", w.rescue, act.FileSHA256(nil))
		}, "", "not on the ledger"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			saved := *w.l.Clone()
			defer func() { *w.l = saved }()
			p := c.aside()
			l := w.admit(trust)
			got := problemAt(l, p)
			switch {
			case c.want == "" && got != "":
				t.Fatalf("the set-aside is a problem: %s", got)
			case c.want != "" && !strings.Contains(got, c.want):
				t.Fatalf("the set-aside's problem is %q, want it to say %q", got, c.want)
			}
			if c.target != "" && setAside(l, c.target) != (c.want == "") {
				t.Errorf("target set aside = %v, want %v", setAside(l, c.target), c.want == "")
			}
		})
	}

	// The forged act alone is a problem; set aside by recovery, it is none,
	// and the rest of the ledger counts as before.
	l := w.admit(trust)
	if problemAt(l, forged) == "" {
		t.Fatal("the forged act is not a problem")
	}
	w.aside(act.Recovery, forged, "ledger-recovery", w.rescue, "")
	l = w.admit(trust)
	if len(l.Problems) != 0 || len(l.Records) != 2 || !setAside(l, forged) || !strings.HasPrefix(l.SetAside[0].Was, "a problem: ") {
		t.Errorf("after the recovery set-aside: problems %v, %d records, set aside %v", l.Problems, len(l.Records), l.SetAside)
	}
}

// A counted pin and a counted set-aside are never set aside; a set-aside that
// is itself a problem may be.
func TestRecoveryNeverTakesOutAPinOrACountedSetAside(t *testing.T) {
	w := newAsideWorld(t)
	trust := Trust{Signers: w.signers}
	p := act.Pin{V: act.PinVersion, Ledger: w.id, Binder: "corpus@1", At: "2026-12-06T00:00:00Z", RecordedBy: "trusted-agent"}
	pin := act.PinRecord{Pin: p, Sig: w.sign(w.owner, act.Namespace, p.Canonical())}
	w.l.Pins = append(w.l.Pins, pin)
	w.l.targets[p.Path()] = pin.File()
	mine := w.act("deliverable:a", act.Approve, "trusted-agent", w.owner)
	good := w.aside(act.Own, mine, "trusted-agent", w.owner, "")
	bad := w.aside(act.Own, mine, "trusted-agent", w.worker, "")

	onPin := w.aside(act.Recovery, p.Path(), "ledger-recovery", w.rescue, "")
	onGood := w.aside(act.Recovery, good, "ledger-recovery", w.rescue, "")
	onBad := w.aside(act.Recovery, bad, "ledger-recovery", w.rescue, "")
	l := w.admit(trust)
	if !strings.Contains(problemAt(l, onPin), "counted pin") || len(l.Pins) != 1 {
		t.Errorf("a counted pin was set aside: %q", problemAt(l, onPin))
	}
	if !strings.Contains(problemAt(l, onGood), "never undone") || !setAside(l, mine) {
		t.Errorf("a counted set-aside was undone: %q", problemAt(l, onGood))
	}
	if problemAt(l, onBad) != "" || problemAt(l, bad) != "" || !setAside(l, bad) {
		t.Errorf("a forged set-aside was not cleared: %q, %q", problemAt(l, onBad), problemAt(l, bad))
	}
}

// Under signer rules, a recovery set-aside by a key the gate's list does not
// hold is left out like any such record: the gate does not honour it, and the
// problem it targets stays.
func TestAGateThatDoesNotListTheRecoveryKeyDoesNotHonourIt(t *testing.T) {
	w := newAsideWorld(t)
	forged := w.act("decision:b", act.Ratify, "trusted-agent", w.worker)
	w.aside(act.Recovery, forged, "ledger-recovery", w.rescue, "")
	r, err := rules.Parse([]byte("default trusted-agent\n"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(w.owner + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	gate, err := signers.ParseSigners([]byte("trusted-agent " + string(pub)))
	if err != nil {
		t.Fatal(err)
	}
	l := w.admit(Trust{Signers: gate, Rules: r})
	if problemAt(l, forged) == "" || len(l.SetAside) != 0 || len(l.LeftOut) != 1 {
		t.Errorf("problems %v, set aside %v, left out %v", l.Problems, l.SetAside, l.LeftOut)
	}
	l = w.admit(Trust{Signers: w.signers, Rules: r})
	if len(l.Problems) != 0 || !setAside(l, forged) {
		t.Errorf("a gate listing the recovery key: problems %v, set aside %v", l.Problems, l.SetAside)
	}
}
