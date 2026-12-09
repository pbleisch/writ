package cli_test

// These are the ledger recovery design's end-to-end checks for key retirement
// by a record set (docs/design.md, "Retiring a key"): rotating a key with the
// record set keeps every approval it made; an act it signs after retirement,
// whatever date it claims, is left out; and a ledger missing a record the set
// names is a problem.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
)

// retirement is a gate's configuration after the trusted agent's key K1 is
// retired: K2 active under the same principal, K1's line marked retired and
// naming its record set, kept beside the list.
type retirement struct {
	k2      string // the new key
	signers string // the gate's signer list after the rotation
	records string // K1's record set
}

// retire runs writ retire-key for the lab's key K1 from a fresh gate clone,
// makes K2, and writes the rotated signer list from the line retire-key
// printed.
func (l *lab) retire() retirement {
	l.t.Helper()
	conf := filepath.Join(l.root, "gate-config")
	if err := os.MkdirAll(conf, 0o755); err != nil {
		l.t.Fatal(err)
	}
	rt := retirement{k2: l.keygen("supervisor-k2"), signers: filepath.Join(conf, "signers"),
		records: filepath.Join(conf, "trusted-agent-k1.records")}
	r := l.mustWrit(l.reader("retire"), "retire-key", "--key", l.key+".pub", "--signers", l.signers, "--out", rt.records)
	_, line, ok := strings.Cut(r.out, "with:\n  ")
	if !ok {
		l.t.Fatalf("retire-key prints no signer-list line: %s", r)
	}
	l.write(rt.signers, "trusted-agent "+l.pub(rt.k2)+"\n"+line)
	return rt
}

// release is an act on the lab's ledger releasing entry, recorded as
// trusted-agent.
func (l *lab) release(entry, commit, at string) act.Act {
	return act.Act{V: act.Version, Ledger: l.ledgerID(), Kind: act.Retire, Verb: act.Release, Entry: entry, AtCommit: commit,
		At: at, By: "Alex", RecordedBy: "trusted-agent", Words: "drop it", Source: "chat:theft"}
}

// A routine rotation: the record set is listed at a tip that verifies, K2 is
// listed and K1 retired, and the writer is re-made with K2. Every approval K1
// made keeps counting, at the gate and for verify. A thief still holding K1
// then pushes a release dated before the retirement: the gate leaves it out and
// keeps the approval; verify reports it. Keeping both keys listed would have
// let it end the approval.
func TestRotatingAKeyWithARecordSetKeepsEveryApproval(t *testing.T) {
	l := newLab(t)
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	l.mustWrit(l.writer, "ratify", notesDecision, "--words", "ratified", "--source", "chat:notes")
	last := l.git(l.writer, "diff-tree", "--no-commit-id", "--name-only", "-r", "refs/heads/writ")
	ratified, err := act.Parse(last, []byte(l.git(l.writer, "show", "refs/heads/writ:"+last)+"\n"))
	if err != nil {
		t.Fatal(err)
	}

	rt := l.retire()
	set := l.read(rt.records)
	mustContain(t, "the record set", set, "# The records key sha256:", "acts/", "pins/")
	if n := strings.Count(set, "\nacts/") + strings.Count(set, "\npins/"); n != 3 {
		t.Errorf("the record set lists %d records, want the pin and two acts:\n%s", n, set)
	}
	mustContain(t, "the rotated list", l.read(rt.signers), `trusted-agent retired="trusted-agent-k1.records" ml-dsa-65 `)

	gate := l.reader("gate")
	l.expect(cli.ExitOK, gate, "check", deliverable, notesDecision, "--at", commit, "--signers", rt.signers)
	l.expect(cli.ExitOK, gate, "verify", "--signers", rt.signers)

	l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", l.writer, "--key", rt.k2,
		"--as", "trusted-agent", "--by", "Alex", "--signers", rt.signers)
	l.mustWrit(l.writer, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")

	// Dated after the approval and before the retirement, as a date-based
	// retirement would have counted it.
	at, err := time.Parse(act.TimeFormat, ratified.Act.At)
	if err != nil {
		t.Fatal(err)
	}
	theft := l.release(deliverable, commit, at.Add(time.Second).Format(act.TimeFormat))
	l.pushAct(l.reader("thief"), theft, l.key, act.Sig{})
	l.git(gate, "fetch", "-q")
	r := l.expect(cli.ExitOK, gate, "check", deliverable, notesDecision, workDecision, "--at", commit, "--signers", rt.signers)
	mustContain(t, "check after the theft", r.out, "met: all 3 requirements", theft.Path(), "which the signer list retires")
	r = l.expect(cli.ExitOK, gate, "status", "--at", commit, "--signers", rt.signers)
	mustContain(t, "status after the theft", r.out, "3 acts", "1 record left out by the signer list or rules", theft.Path())
	r = l.expect(cli.ExitInvalid, gate, "verify", "--signers", rt.signers)
	mustContain(t, "verify after the theft", r.out, "! "+theft.Path()+": signed with key", "1 problem")

	// Rotating by keeping both keys listed would have let the theft end the
	// approval, and verify would pass it.
	both := filepath.Join(l.root, "gate-config", "signers.both")
	l.write(both, "trusted-agent "+l.pub(l.key)+"\ntrusted-agent "+l.pub(rt.k2)+"\n")
	l.expect(cli.ExitNotGranted, gate, "check", deliverable, "--at", commit, "--signers", both)
	l.expect(cli.ExitOK, gate, "verify", "--signers", both)
}

// The record set names what the gate verified when it was listed. A ledger
// rewound past one of those records is a problem at the gate, read from the
// tip alone, where the list from before the rotation would have answered
// "not granted" without a word. A set naming a file the ledger never held is
// the same problem.
func TestARecordSetNamingARecordThatIsNotThereIsAProblem(t *testing.T) {
	l := newLab(t)
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	approval := l.git(l.writer, "diff-tree", "--no-commit-id", "--name-only", "-r", "refs/heads/writ")
	rt := l.retire()

	l.git(l.root, "--git-dir", l.forge, "update-ref", "refs/heads/writ", "refs/heads/writ~1")
	gate := l.reader("gate")
	l.expect(cli.ExitNotGranted, gate, "check", deliverable, "--at", commit, "--signers", l.signers)
	r := l.expect(cli.ExitInvalid, gate, "check", deliverable, "--at", commit, "--signers", rt.signers)
	mustContain(t, "check after the rewind", r.out, "no result", approval, "trusted-agent-k1.records", "holds no such record")
	r = l.expect(cli.ExitInvalid, gate, "verify", "--signers", rt.signers)
	mustContain(t, "verify after the rewind", r.out, "! "+approval+": the record set")

	l.undoForge(gate)
	l.git(gate, "fetch", "-q")
	l.expect(cli.ExitOK, gate, "check", deliverable, "--at", commit, "--signers", rt.signers)
	never := "acts/2026/" + strings.Repeat("0d", 32) + ".json"
	l.write(rt.records, l.read(rt.records)+never+"\n")
	r = l.expect(cli.ExitInvalid, gate, "check", deliverable, "--at", commit, "--signers", rt.signers)
	mustContain(t, "check with a set naming a record never there", r.out, never, "holds no such record")
}

// retire-key lists only from a tip that verifies, with the list that still
// counts the key, and writes a record set once. Without --out it prints the set
// and says on stderr how to use it.
func TestRetireKeyListsOnlyFromATipThatVerifies(t *testing.T) {
	l := newLab(t)
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	rt := l.retire()
	gate := l.reader("gate")

	r := l.mustWrit(gate, "retire-key", "--key", l.key+".pub", "--signers", l.signers)
	if r.out != l.read(rt.records) {
		t.Errorf("retire-key prints another set than it wrote:\n%s\nwant:\n%s", r.out, l.read(rt.records))
	}
	mustContain(t, "retire-key's guidance", r.stderr, "replace the line that lists it with:", `retired="<record set>"`)

	r = l.expect(cli.ExitError, gate, "retire-key", "--key", l.key+".pub", "--signers", l.signers, "--out", rt.records)
	mustContain(t, "retire-key onto a set that exists", r.stderr, "exists")
	r = l.expect(cli.ExitError, gate, "retire-key", "--key", l.key+".pub", "--signers", rt.signers)
	mustContain(t, "retire-key with a list that retires the key", r.stderr, "already retires key")
	r = l.expect(cli.ExitError, gate, "retire-key", "--key", l.worker+".pub", "--signers", l.signers)
	mustContain(t, "retire-key of a key the list does not hold", r.stderr, "does not list key")

	forged := l.forgeAct(commit)
	l.git(gate, "fetch", "-q")
	out := filepath.Join(l.root, "gate-config", "after-forgery.records")
	r = l.expect(cli.ExitInvalid, gate, "retire-key", "--key", l.key+".pub", "--signers", l.signers, "--out", out)
	mustContain(t, "retire-key on a ledger that fails", r.out, "! "+forged.Path(), "not listing the records of key", "fails verification")
	if _, err := os.Stat(out); err == nil {
		t.Error("retire-key wrote a record set from a tip that fails verification")
	}
}

// A writer whose signer list retires its key records nothing: the act would
// not count. writ init refuses to make a writer with a retired key.
func TestAWriterWithARetiredKeyRecordsNothing(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)
	rt := l.retire()

	// The writer's own list, beside which its record set now lives.
	l.write(filepath.Join(filepath.Dir(l.signers), filepath.Base(rt.records)), l.read(rt.records))
	l.write(l.signers, l.read(rt.signers))
	r := l.expect(cli.ExitRefused, l.writer, "ratify", notesDecision, "--words", "ratified", "--source", "chat:notes")
	mustContain(t, "a writer with a retired key", r.stderr, "would not count", "which the signer list retires")

	r = l.expect(cli.ExitError, l.root, "init", "--corpus", l.url, "--dir", l.writer, "--key", l.key,
		"--as", "trusted-agent", "--by", "Alex", "--signers", rt.signers)
	mustContain(t, "init with a retired key", r.stderr, "retires key", "trusted-agent-k1.records")
}

// writ v0.1.0 refuses a 0.2 signer list (exit 2), retired lines or none: its
// keys are writ's, not OpenSSH's. So no gate left on v0.1.0 reads a moved list
// as anything but an error.
func TestWritV010RefusesA02SignerList(t *testing.T) {
	old := buildRelease(t, "v0.1.0")
	l := newLab(t)
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	rt := l.retire()
	gate := l.reader("gate")
	for name, list := range map[string]string{"the lab's list": l.signers, "a list that retires a key": rt.signers} {
		for _, args := range [][]string{
			{"check", deliverable, "--at", commit, "--signers", list},
			{"verify", "--signers", list},
		} {
			r := runRelease(t, old, gate, args...)
			if r.code != cli.ExitError {
				t.Errorf("v0.1.0 writ %s with %s: want exit 2, got %s", args[0], name, r)
			}
			mustContain(t, "v0.1.0 writ "+args[0]+" with "+name, r.stderr, "signer list")
		}
	}
}
