package cli_test

// These walk through the restore procedure (README.md, "Restoring a ledger",
// and docs/design.md, "The restore procedure") with the commands it documents,
// one test per case, so the procedure cannot drift from the code. Each test
// first shows the signs the procedure's table tells the cases apart by.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
)

// gateCheck runs the gate's check with its witness in a fresh depth 1 fetch.
func (l *lab) gateCheck(want int, name, witness string) result {
	l.t.Helper()
	return l.expect(want, l.ci(name), "check", deliverable, "--at", "main", "--signers", l.signers, "--witness", witness)
}

// seedGate approves the deliverable and ratifies a decision, and seeds the
// gate's witness from that tip.
func (l *lab) seedGate() (witness string) {
	l.t.Helper()
	l.approve(deliverable, words)
	l.mustWrit(l.writer, "ratify", notesDecision, "--words", "ratified: notes live in a corpus", "--source", "chat:notes")
	witness = l.gateState("witness")
	l.expect(cli.ExitOK, l.ci("seed"), "verify", "--signers", l.signers, "--seed-witness", witness)
	return witness
}

// Case 1, the forge lost the branch: the gate finds no ledger, and the
// writer's sync says so and re-publishes it. The gate's witness passes the
// re-published tip.
func TestRestoreALedgerTheForgeLost(t *testing.T) {
	l := newLab(t)
	witness := l.seedGate()
	l.git(l.root, "--git-dir", l.forge, "update-ref", "-d", "refs/heads/writ")

	gate := l.reader("gate")
	r := l.expect(cli.ExitNoLedger, gate, "check", deliverable, "--at", "main", "--signers", l.signers, "--witness", witness)
	mustContain(t, "the gate", r.stderr, "no ledger")

	r = l.mustWrit(l.writer, "sync")
	mustContain(t, "sync", r.stderr, "the forge no longer has the ledger branch")
	mustContain(t, "sync", r.out, "pushed the ledger to the forge")
	l.gateCheck(cli.ExitOK, "republished", witness)
	l.expect(cli.ExitOK, l.ci("update"), "verify", "--signers", l.signers, "--witness", witness, "--update-witness")
}

// Case 1, the forge rewound the branch past a release: the gate's witness
// names the release the tip lacks, and the writer's sync says the forge moved
// backwards and pushes back what it lost, after which the gate passes again.
func TestRestoreALedgerTheForgeRewound(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)
	before := l.git(l.writer, "rev-parse", "refs/heads/writ")
	l.mustWrit(l.writer, "release", deliverable, "--words", "release step 1", "--source", "chat:release")
	release := l.git(l.writer, "diff-tree", "-r", "--name-only", "--no-commit-id", "refs/heads/writ")
	witness := l.gateState("witness")
	l.expect(cli.ExitOK, l.ci("seed"), "verify", "--signers", l.signers, "--seed-witness", witness)

	l.git(l.root, "--git-dir", l.forge, "update-ref", "refs/heads/writ", before)
	l.expect(cli.ExitOK, l.ci("no-witness"), "check", deliverable, "--at", "main", "--signers", l.signers)
	r := l.gateCheck(cli.ExitInvalid, "rewound", witness)
	mustContain(t, "the gate", r.out, release, "lacks it")

	r = l.mustWrit(l.writer, "sync")
	mustContain(t, "sync", r.stderr, "moved backwards", "acts it lost are being restored")
	mustContain(t, "sync", r.out, "pushed the ledger to the forge")
	l.gateCheck(cli.ExitNotGranted, "united", witness)
	l.expect(cli.ExitOK, l.ci("update"), "verify", "--signers", l.signers, "--witness", witness, "--update-witness")
}

// Case 2, a bad file on the tip: the gate names the file and its witness
// still holds; the writer's sync is in step but it records nothing. The
// recovery key sets the file aside through the writer clone, and the gate
// passes with every approval.
func TestRestoreALedgerWithABadFile(t *testing.T) {
	l := newLab(t)
	rescue := l.withRecoveryKey()
	commit := l.git(l.author, "rev-parse", "HEAD")
	witness := l.seedGate()
	forged := l.forgeAct(commit)

	r := l.gateCheck(cli.ExitInvalid, "forged", witness)
	mustContain(t, "the gate", r.out, "no result: the ledger fails verification", forged.Path(), "is not on the signer list")
	if strings.Contains(r.out, "lacks it") || strings.Contains(r.out, "changed after") {
		t.Errorf("the witness should hold, the bad file only adds:\n%s", r)
	}
	r = l.mustWrit(l.writer, "sync")
	mustContain(t, "sync", r.out, "in step")
	r = l.expect(cli.ExitInvalid, l.writer, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
	mustContain(t, "the writer", r.stderr, "refusing to record onto a ledger that fails verification", forged.Path())
	r = l.expect(cli.ExitInvalid, l.writer, "verify", "--signers", l.signers)
	mustContain(t, "verify", r.out, forged.Path(), "is not on the signer list")
	if strings.Contains(r.out, "changes it") || strings.Contains(r.out, "removes it") {
		t.Errorf("verify names a changed history for a bad file:\n%s", r)
	}

	l.recover(cli.ExitOK, forged.Path(), rescue)
	l.gateCheck(cli.ExitOK, "set-aside", witness)
	l.expect(cli.ExitOK, l.ci("set-aside-notes"), "check", notesDecision, "--at", "main", "--signers", l.signers, "--witness", witness)
	l.expect(cli.ExitOK, l.ci("update"), "verify", "--signers", l.signers, "--witness", witness, "--update-witness")
}

// forgedCopy is the record at path on the forge's tip, signed again with the
// worker's key: the same act, so the same path, with other bytes.
func (l *lab) forgedCopy(path string) []byte {
	l.t.Helper()
	rec, err := act.Parse(path, l.fileOf(path))
	if err != nil {
		l.t.Fatal(err)
	}
	return act.Record{Act: rec.Act, Sig: l.sign(l.worker, rec.Act.Canonical())}.File()
}

// restore follows the procedure's steps for a ledger whose paths hold
// conflicting bytes, from writer clone source: it finds the known-good tip,
// keeps the damaged branch as evidence, force-pushes the good tip, and brings
// every writer clone back to it. It returns the good tip. witness is the
// gate's, which the good tip must satisfy.
func (l *lab) restore(witness, source string, writers ...string) string {
	l.t.Helper()
	// Find the known-good tip: the writer's branch, or else the newest tip in
	// its reflog that verifies.
	good := ""
	for line := range strings.SplitSeq(l.git(source, "reflog", "--format=%H", "refs/heads/writ"), "\n") {
		if l.writ(source, "verify", "--signers", l.signers, "--ledger", line).code == cli.ExitOK {
			good = line
			break
		}
	}
	if good == "" {
		l.t.Fatal("no tip in the writer clone's reflog verifies")
	}
	l.expect(cli.ExitOK, source, "verify", "--signers", l.signers, "--ledger", good, "--witness", witness)

	// Keep the damaged branch as evidence, then put the good tip back.
	l.git(source, "fetch", "-q", "origin")
	damaged := l.git(source, "rev-parse", "refs/remotes/origin/writ")
	evidence := filepath.Join(l.root, "evidence", "ledger-damaged.bundle")
	if err := os.MkdirAll(filepath.Dir(evidence), 0o755); err != nil {
		l.t.Fatal(err)
	}
	l.git(source, "bundle", "create", "-q", evidence, "refs/remotes/origin/writ")
	l.git(source, "push", "-q", "--force-with-lease=writ:"+damaged, "origin", good+":refs/heads/writ")

	// Every writer clone: fetch, reset the branch if it holds a changed or
	// removed file, and sync.
	for _, w := range append([]string{source}, writers...) {
		l.git(w, "fetch", "-q", "origin")
		if l.git(w, "diff", "--name-only", "--diff-filter=MD", "origin/writ", "writ") != "" {
			l.git(w, "update-ref", "refs/heads/writ", "origin/writ")
		}
		if r := l.mustWrit(w, "sync"); !strings.Contains(r.out, "in step") {
			l.t.Errorf("writer %s is not in step after the restore: %s", w, r)
		}
	}
	if out := l.git(l.root, "bundle", "list-heads", evidence); !strings.Contains(out, damaged) {
		l.t.Errorf("the evidence bundle does not hold the damaged tip %s: %s", damaged, out)
	}
	return good
}

// Case 3, the forge's branch rewritten so a path holds other bytes (a real
// act's file swapped for a forged signature over the same act, on a fresh
// history): the gate names the forgery, and the writer's sync refuses the
// path. The writer's own tip is the known-good tip; force-pushing it back
// brings the gate and the writer back with every approval.
func TestRestoreALedgerRewrittenWithConflictingBytes(t *testing.T) {
	l := newLab(t)
	witness := l.seedGate()
	approval := l.pathOf(strings.Fields(l.git(l.writer, "log", "-1", "--format=%b", "refs/heads/writ~1"))[1])

	hand := l.reader("hand")
	l.git(hand, "checkout", "-q", "writ")
	l.write(filepath.Join(hand, filepath.FromSlash(approval)), string(l.forgedCopy(approval)))
	l.git(hand, "checkout", "-q", "--orphan", "rewritten")
	l.git(hand, "add", "-A")
	l.git(hand, "commit", "-q", "-m", "start the writ ledger")
	l.git(hand, "push", "-q", "--force", "origin", "rewritten:writ")

	r := l.gateCheck(cli.ExitInvalid, "rewritten", witness)
	mustContain(t, "the gate", r.out, approval)
	r = l.expect(cli.ExitRefused, l.writer, "sync")
	mustContain(t, "sync", r.stderr, approval, "differs between this clone and the forge")
	r = l.expect(cli.ExitRefused, l.writer, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
	mustContain(t, "the writer", r.stderr, "could not be brought in step with the forge", approval)

	good := l.restore(witness, l.writer)
	if good != l.git(l.writer, "rev-parse", "refs/heads/writ") {
		t.Errorf("the writer's branch should be the good tip")
	}
	// The refused write recorded nothing; the writer records again.
	r = l.mustWrit(l.writer, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
	mustContain(t, "approve again", r.out, "published to origin/writ")
	l.gateCheck(cli.ExitOK, "restored", witness)
	l.expect(cli.ExitOK, l.ci("update"), "verify", "--signers", l.signers, "--witness", witness, "--update-witness")
}

// Case 3 again, with the change committed on top of the forge's tip: each
// writer clone's sync refuses it, naming the file and the commit, and keeps
// its own tip, which is the known-good tip. A clone that holds the change
// anyway, as one that took it before sync refused such commits does, is reset
// by the restore; both record again.
func TestRestoreALedgerChangedOnTopOfTheWritersTip(t *testing.T) {
	l := newLab(t)
	witness := l.seedGate()
	approval := l.pathOf(strings.Fields(l.git(l.writer, "log", "-1", "--format=%b", "refs/heads/writ~1"))[1])
	other := filepath.Join(l.root, "agent-home", "ledgers", "lab-2")
	l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", other, "--key", l.key,
		"--as", "trusted-agent", "--by", "Alex", "--signers", l.signers)
	good := l.git(l.writer, "rev-parse", "refs/heads/writ")

	hand := l.reader("hand")
	l.git(hand, "checkout", "-q", "writ")
	l.write(filepath.Join(hand, filepath.FromSlash(approval)), string(l.forgedCopy(approval)))
	l.git(hand, "commit", "-q", "-am", "swap a file")
	l.git(hand, "push", "-q", "origin", "writ")
	changed := l.git(hand, "rev-parse", "HEAD")

	l.gateCheck(cli.ExitInvalid, "changed", witness)
	for _, w := range []string{l.writer, other} {
		r := l.expect(cli.ExitInvalid, w, "sync")
		mustContain(t, "sync", r.stderr, approval, "commit "+changed[:12]+" changes it")
		if got := l.git(w, "rev-parse", "refs/heads/writ"); got != good {
			t.Errorf("writer %s moved to %s after its sync refused the forge", w, got)
		}
	}
	r := l.expect(cli.ExitInvalid, l.writer, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
	mustContain(t, "the writer", r.stderr, "could not be brought in step with the forge", approval, "changes it")
	r = l.expect(cli.ExitInvalid, l.writer, "verify", "--signers", l.signers)
	mustContain(t, "verify", r.out, approval, "changes it, and acts are only ever added")

	// The second clone holds the change, as if it had taken it before sync
	// refused it.
	l.git(other, "update-ref", "refs/heads/writ", changed)
	if got := l.restore(witness, l.writer, other); got != good {
		t.Errorf("the restore found %s, and the writer's own tip %s is the good one", got, good)
	}
	l.gateCheck(cli.ExitOK, "restored", witness)
	l.mustWrit(other, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
	l.mustWrit(l.writer, "release", notesDecision, "--words", "release 0001", "--source", "chat:r")
	l.expect(cli.ExitOK, l.ci("update"), "verify", "--signers", l.signers, "--witness", witness, "--update-witness")
}

// Total loss: the forge lost the branch and no writer clone survives, but a
// depth 1 copy of the files does. A new orphan commit of that tree, pushed,
// verifies; the gate's witness accepts it, and a new writer clone adopts it.
func TestRestoreALedgerFromItsFilesAlone(t *testing.T) {
	l := newLab(t)
	witness := l.seedGate()
	copyOf := l.ci("surviving-copy")
	l.git(l.root, "--git-dir", l.forge, "update-ref", "-d", "refs/heads/writ")
	if err := os.RemoveAll(l.writer); err != nil {
		t.Fatal(err)
	}

	restored := l.git(copyOf, "commit-tree", "writ^{tree}", "-m", "restore the writ ledger from a depth 1 copy")
	l.git(copyOf, "push", "-q", l.url, restored+":refs/heads/writ")

	l.gateCheck(cli.ExitOK, "rebuilt", witness)
	fresh := filepath.Join(l.root, "agent-home", "ledgers", "lab-new")
	r := l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", fresh, "--key", l.key,
		"--as", "trusted-agent", "--by", "Alex", "--signers", l.signers)
	mustContain(t, "init", r.out, "adopted the existing writ branch")
	l.mustWrit(fresh, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
	l.expect(cli.ExitOK, l.ci("update"), "verify", "--signers", l.signers, "--witness", witness, "--update-witness")
}

// Reseeding a gate's witness, as the procedure does it: the old witness,
// kept aside, refuses a stale tip that lost a release, so seeding from it
// would accept the loss; a damaged witness stops the gate (exit 2) and is
// moved aside, and the gate seeds a new one from the tip it confirmed is the
// writer clone's, which lists the same files as before the damage.
func TestReseedAGatesWitnessFromAKnownGoodTip(t *testing.T) {
	l := newLab(t)
	witness := l.seedGate()
	stale := l.git(l.writer, "rev-parse", "refs/heads/writ")
	l.mustWrit(l.writer, "release", deliverable, "--words", "release step 1", "--source", "chat:release")
	l.expect(cli.ExitOK, l.ci("update"), "verify", "--signers", l.signers, "--witness", witness, "--update-witness")
	accepted := l.read(witness)

	ci := l.ci("stale")
	l.git(ci, "fetch", "-q", "--depth", "1", l.url, "+"+stale+":refs/heads/writ")
	r := l.expect(cli.ExitInvalid, ci, "verify", "--signers", l.signers, "--witness", witness)
	mustContain(t, "verify of a stale tip against the witness", r.out, "lacks it")

	l.write(witness, accepted[:len(accepted)/2])
	r = l.gateCheck(cli.ExitError, "damaged", witness)
	mustContain(t, "the gate", r.stderr, "file witness")

	r = l.mustWrit(l.writer, "sync")
	mustContain(t, "sync", r.out, "in step")
	good := l.git(l.writer, "rev-parse", "refs/heads/writ")
	ci = l.ci("reseed")
	if got := l.git(ci, "rev-parse", "writ"); got != good {
		t.Fatalf("the gate fetched %s, the writer holds %s", got, good)
	}
	if err := os.Rename(witness, witness+".old"); err != nil {
		t.Fatal(err)
	}
	l.expect(cli.ExitError, ci, "verify", "--signers", l.signers, "--witness", witness+".old")
	l.expect(cli.ExitOK, ci, "verify", "--signers", l.signers, "--seed-witness", witness)
	if got := l.read(witness); got != accepted {
		t.Errorf("the reseeded witness differs from the one the gate accepted:\n%s\nwas:\n%s", got, accepted)
	}
	l.gateCheck(cli.ExitNotGranted, "reseeded", witness)
}
