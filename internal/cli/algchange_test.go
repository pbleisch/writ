package cli_test

// TestAlgorithmChangeRunbook runs the algorithm-change runbook, README
// "Changing signature type", in the order the README gives its steps. Any
// change to the runbook's steps changes this test in the same pull request.
//
// The runbook moves a principal's key from an algorithm A to an algorithm B:
// writ learns B, every reader upgrades, a B key is made, the A key's records
// are listed with retire-key, the signer list gains the B line and retires the
// A line, the writer is re-made on B, a writ release marks A retired-only, and
// if A is broken, its bad records are set aside with the recovery key. The
// test runs it twice: a writer moving from ML-DSA-65 to SLH-DSA-SHA2-128s, and
// the recovery key moving from SLH-DSA-SHA2-128s to ML-DSA-65, so both
// directions and both namespaces are covered. sig.OverrideStatusForTest stands
// in for the release that marks A retired-only.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
	"github.com/pbleisch/writ/internal/sig"
)

// algChange is one run of the runbook: which principal moves, from A to B.
type algChange struct {
	name      string
	principal string // the principal whose key moves
	a, b      sig.Algorithm
	recovery  bool // the recovery key moves, rather than the writer's
}

func TestAlgorithmChangeRunbook(t *testing.T) {
	for _, c := range []algChange{
		{name: "writer from ml-dsa-65 to slh-dsa-sha2-128s", principal: "trusted-agent", a: sig.MLDSA65, b: sig.SLHDSASHA2128s},
		{name: "recovery key from slh-dsa-sha2-128s to ml-dsa-65", principal: recoverer, a: sig.SLHDSASHA2128s, b: sig.MLDSA65, recovery: true},
	} {
		t.Run(c.name, func(t *testing.T) { runRunbook(t, c) })
	}
}

func runRunbook(t *testing.T, c algChange) {
	// Setup: a lab ledger with a writer on ML-DSA-65 and a recovery key on
	// SLH-DSA-SHA2-128s, holding one approval and one pin.
	l := newLab(t)
	rescue := l.withRecoveryKey()
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	approval := l.approvalPath()
	approved, err := act.Parse(approval, l.fileOf(approval))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Fields(l.git(l.writer, "ls-tree", "-r", "--name-only", "writ", "pins/"))); n != 1 {
		t.Fatalf("the lab ledger holds %d pins, want 1", n)
	}
	before := l.read(l.signers) // the gate's list before the runbook
	gate := l.reader("gate")
	l.expect(cli.ExitOK, gate, "check", deliverable, "--at", commit, "--signers", l.signers)

	// The key that moves, and the recovery key once the runbook is done.
	oldKey, newRescue := l.key, rescue
	if c.recovery {
		oldKey = rescue
	}
	conf := filepath.Join(l.root, "gate-config")
	rotated := filepath.Join(conf, "signers")
	records := filepath.Join(conf, c.principal+"-"+string(c.a)+".records")
	var newKey string
	var bad string // a file signed with the A key after its retirement

	// step runs one step of the runbook as a subtest. The steps share the lab,
	// so a step that fails stops the rest.
	step := func(name string, f func(t *testing.T)) {
		t.Helper()
		parent := l.t
		ok := t.Run(name, func(t *testing.T) {
			l.t = t
			f(t)
		})
		l.t = parent
		if !ok {
			t.FailNow()
		}
	}

	step("0 writ learns B", func(t *testing.T) {
		if _, err := sig.ParseAlgorithm(string(c.b)); err != nil {
			t.Fatalf("writ does not know %s: %v", c.b, err)
		}
		if st := c.b.Status(); st != sig.Current {
			t.Fatalf("%s is %s, want current", c.b, st)
		}
	})

	step("1 every reader knows B before a B key is listed", func(t *testing.T) {
		// A reader that does not know an algorithm refuses the list (exit 2)
		// rather than misreading it. ml-dsa-87 stands for a B this writ has
		// not learned.
		unknown := filepath.Join(l.root, "unknown-alg", "signers")
		l.write(unknown, before+"trusted-agent ml-dsa-87 AAAA\n")
		for _, args := range [][]string{
			{"check", deliverable, "--at", commit, "--signers", unknown},
			{"verify", "--signers", unknown},
		} {
			r := l.expect(cli.ExitError, gate, args...)
			mustContain(t, "writ "+args[0]+" with a list naming an unknown algorithm", r.stderr, "ml-dsa-87")
		}
	})

	step("2 make a B key", func(t *testing.T) {
		newKey = filepath.Join(l.root, "keys", c.principal+"-"+string(c.b))
		r := l.mustWrit(l.root, "keygen", "--alg", string(c.b), "--out", newKey)
		mustContain(t, "keygen", r.out, "fingerprint: sha256:", "<principal> "+string(c.b)+" ")
		if c.recovery {
			newRescue = newKey
		}
	})

	var retiredLine string
	step("3 list the A key's records", func(t *testing.T) {
		if err := os.MkdirAll(conf, 0o755); err != nil {
			t.Fatal(err)
		}
		r := l.mustWrit(gate, "retire-key", "--key", oldKey+".pub", "--signers", l.signers, "--out", records)
		_, line, ok := strings.Cut(r.out, "with:\n  ")
		if !ok {
			t.Fatalf("retire-key prints no signer-list line: %s", r)
		}
		retiredLine = line
		mustContain(t, "the retired line", retiredLine, c.principal+" ", `retired="`+filepath.Base(records)+`"`, string(c.a)+" ")
		set := l.read(records)
		mustContain(t, "the record set", set, "# The records key sha256:")
		if c.recovery {
			// The recovery key has signed nothing yet.
			if strings.Contains(set, "\nacts/") || strings.Contains(set, "\npins/") {
				t.Errorf("the recovery key's record set lists records it never signed:\n%s", set)
			}
		} else {
			mustContain(t, "the record set", set, "\n"+approval+"\n", "\npins/")
		}
	})

	step("4 edit the signer list", func(t *testing.T) {
		var list strings.Builder
		replaced := false
		for line := range strings.Lines(before) {
			if strings.HasSuffix(strings.TrimSpace(line), l.pub(oldKey)) {
				list.WriteString(retiredLine)
				replaced = true
				continue
			}
			list.WriteString(line)
		}
		if !replaced {
			t.Fatalf("the list does not hold the A key:\n%s", before)
		}
		opts := ""
		if c.recovery {
			opts = `namespaces="` + act.RecoverNamespace + `" `
		}
		list.WriteString(c.principal + " " + opts + l.pub(newKey) + "\n")
		l.write(rotated, list.String())
		mustContain(t, "the rotated list", l.read(rotated), `retired="`+filepath.Base(records)+`" `+string(c.a)+" ", c.principal+" "+opts+string(c.b)+" ")

		// Assertion 1: every old approval still counts, at the gate and for
		// verify.
		l.expect(cli.ExitOK, gate, "check", deliverable, "--at", commit, "--signers", rotated)
		r := l.expect(cli.ExitOK, gate, "status", "--at", commit, "--signers", rotated)
		mustContain(t, "status", r.out, "approved     "+deliverable)
		l.expect(cli.ExitOK, gate, "verify", "--signers", rotated)
	})

	step("5 re-make the writer on B", func(t *testing.T) {
		// When the recovery key moves, the writer keeps its key and is
		// re-made on the new list, which is how it learns the B recovery key.
		writerKey := newKey
		if c.recovery {
			writerKey = l.key
		}
		l.writer = filepath.Join(l.root, "agent-home", "ledgers", "lab-"+string(c.b))
		l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", l.writer, "--key", writerKey,
			"--as", "trusted-agent", "--by", "Alex", "--signers", rotated)
		l.mustWrit(l.writer, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
		l.git(gate, "fetch", "-q")
		l.expect(cli.ExitOK, gate, "check", deliverable, workDecision, "--at", commit, "--signers", rotated)

		// Assertion 2: a new record made with the old A key, dated before the
		// retirement, is left out at the gate and is a problem for verify.
		at, err := time.Parse(act.TimeFormat, approved.Act.At)
		if err != nil {
			t.Fatal(err)
		}
		dated := at.Add(time.Second).Format(act.TimeFormat)
		if c.recovery {
			// A recovery set-aside of the approval, signed with the old
			// recovery key.
			a := act.Aside{V: act.AsideVersion, Ledger: l.ledgerID(), Authority: act.Recovery, Target: approval,
				TargetSHA256: act.FileSHA256(l.fileOf(approval)), At: dated, By: "Alex",
				RecordedBy: recoverer, Words: recoverWord, Source: incident}
			bad = l.pushAside("thief", a, oldKey).Aside.Path()
		} else {
			theft := l.release(deliverable, commit, dated)
			l.pushAct(l.reader("thief"), theft, oldKey, act.Sig{})
			bad = theft.Path()
		}
		l.git(gate, "fetch", "-q")
		r := l.expect(cli.ExitOK, gate, "check", deliverable, workDecision, "--at", commit, "--signers", rotated)
		mustContain(t, "check after the A key signs again", r.out, "met: all 2 requirements")
		r = l.expect(cli.ExitOK, gate, "status", "--at", commit, "--signers", rotated)
		mustContain(t, "status after the A key signs again", r.out, "1 record left out by the signer list or rules", bad, "which the signer list retires")
		r = l.expect(cli.ExitInvalid, gate, "verify", "--signers", rotated)
		mustContain(t, "verify after the A key signs again", r.out, "! "+bad+": signed with key", "1 problem")
	})

	step("6 retire the algorithm", func(t *testing.T) {
		sig.OverrideStatusForTest(t, c.a, sig.RetiredOnly)

		// Assertion 3: a list that still holds an unretired A key exits 2.
		for _, args := range [][]string{
			{"check", deliverable, "--at", commit, "--signers", l.signers},
			{"verify", "--signers", l.signers},
		} {
			r := l.expect(cli.ExitError, gate, args...)
			mustContain(t, "writ "+args[0]+" with a list holding an unretired "+string(c.a)+" key", r.stderr,
				string(c.a)+", which is retired-only", "retire the key")
		}

		// Assertion 4: writ init with an A key is refused.
		r := l.writ(l.root, "init", "--corpus", l.url, "--dir", filepath.Join(l.root, "agent-home", "ledgers", "lab-"+string(c.a)),
			"--key", oldKey, "--as", "trusted-agent", "--by", "Alex", "--signers", rotated)
		if r.code == cli.ExitOK {
			t.Fatalf("writ init with a %s key made a writer: %s", c.a, r)
		}
		mustContain(t, "writ init with an A key", r.stderr, string(c.a), "retired-only")

		// Assertion 5: writ keygen --alg A is refused.
		r = l.expect(cli.ExitError, l.root, "keygen", "--alg", string(c.a), "--out", filepath.Join(l.root, "keys", "another-"+string(c.a)))
		mustContain(t, "writ keygen --alg "+string(c.a), r.stderr, "retired-only", "writ no longer makes keys of it")

		// Assertion 6: the retired list from step 4 still loads, and every old
		// approval still counts.
		r = l.expect(cli.ExitOK, gate, "check", deliverable, workDecision, "--at", commit, "--signers", rotated)
		mustContain(t, "check with A retired-only", r.out, "met: all 2 requirements")
		r = l.expect(cli.ExitOK, gate, "status", "--at", commit, "--signers", rotated)
		mustContain(t, "status with A retired-only", r.out, "approved     "+deliverable, "approved     "+workDecision)
		r = l.expect(cli.ExitInvalid, gate, "verify", "--signers", rotated)
		mustContain(t, "verify with A retired-only", r.out, "! "+bad+": signed with key", "1 problem")
	})

	step("7 set aside what the broken A key signed", func(t *testing.T) {
		sig.OverrideStatusForTest(t, c.a, sig.RetiredOnly)
		counted := l.standing(gate, commit, rotated)

		// Assertion 7: a bad file signed with the A key is set aside with the
		// recovery key, and the gate answers from what it counted before.
		r := l.recover(cli.ExitOK, bad, newRescue)
		mustContain(t, "recover", r.out, "set aside "+bad, "published to origin/writ")
		l.git(gate, "fetch", "-q")
		r = l.expect(cli.ExitOK, gate, "check", deliverable, workDecision, "--at", commit, "--signers", rotated)
		mustContain(t, "check after the set-aside", r.out, "met: all 2 requirements")
		r = l.expect(cli.ExitOK, gate, "status", "--at", commit, "--signers", rotated)
		mustContain(t, "status after the set-aside", r.out, "1 file set aside", bad, "approved     "+deliverable, "approved     "+workDecision)
		r = l.expect(cli.ExitOK, gate, "verify", "--signers", rotated)
		mustContain(t, "verify after the set-aside", r.out, "1 file set aside", bad)
		if got := l.standing(gate, commit, rotated); got != counted {
			t.Errorf("the gate's standing changed with the set-aside:\n%s\nwant:\n%s", got, counted)
		}
	})
}

// standing is every entry's standing as writ status --json gives it at commit
// under the signer list.
func (l *lab) standing(gate, commit, signers string) string {
	l.t.Helper()
	var doc struct {
		Entries json.RawMessage `json:"entries"`
	}
	r := l.expect(cli.ExitOK, gate, "status", "--at", commit, "--signers", signers, "--json")
	if err := json.Unmarshal([]byte(r.out), &doc); err != nil {
		l.t.Fatalf("status --json: %v\n%s", err, r.out)
	}
	return string(doc.Entries)
}
