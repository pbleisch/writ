package cli_test

// A record counts only on the ledger it was recorded on. One trusted agent
// serving two repositories signs both ledgers with one key, listed once, so a
// record's signature cannot tell them apart: the ledger record can. These
// tests copy records from one such ledger to the other as anyone who can push
// the second ledger's branch could, and require every reader of the second to
// count none of them.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
)

// lastPath is the path of the record the writer committed last.
func (l *lab) lastPath() string {
	l.t.Helper()
	return l.pathOf(l.lastRecord())
}

// transplant copies the file at path on from's ledger onto l's, as an ordinary
// commit pushed to l's forge.
func (l *lab) transplant(from *lab, path string) {
	l.t.Helper()
	data := from.fileOf(path)
	l.handPush("transplant-"+filepath.Base(path), func(dir string) {
		l.write(filepath.Join(dir, filepath.FromSlash(path)), string(data))
	})
}

// The scout's experiment: an approval recorded on ledger A, copied into ledger
// B's writ branch and pushed, must not approve the same entry on B, though B's
// signer list holds the key that signed it under the name it was signed as.
// Every reader of B says why, and verify fails; B's own approval still counts.
func TestAnActCopiedFromAnotherLedgerDoesNotCount(t *testing.T) {
	a := newLab(t)
	b := a.another("b")
	a.approve(deliverable, words)
	copied := a.lastPath()
	b.transplant(a, copied)

	gate := b.reader("gate")
	r := b.expect(cli.ExitNotGranted, gate, "check", deliverable, "--at", "HEAD", "--signers", b.signers)
	if !strings.HasPrefix(r.out, "not granted: "+deliverable+": no act grants it") {
		t.Errorf("check does not say B never granted it:\n%s", r.out)
	}
	mustContain(t, "check", r.out, "1 record from another ledger", copied, "recorded on ledger ")
	r = b.expect(cli.ExitInvalid, gate, "verify", "--signers", b.signers)
	mustContain(t, "verify", r.out, "! "+copied+": recorded on ledger ", "from another ledger")
	r = b.expect(cli.ExitOK, gate, "status", "--signers", b.signers)
	mustContain(t, "status", r.out, "not granted  "+deliverable, "1 record from another ledger", copied)
	r = b.expect(cli.ExitOK, gate, "why", deliverable, "--signers", b.signers)
	mustContain(t, "why", r.out, "no act names it", copied)

	// A gate reads a depth 1 fetch, and needs nothing more to tell.
	ci := b.ci("depth1")
	b.expect(cli.ExitNotGranted, ci, "check", deliverable, "--at", "main", "--signers", b.signers)
	b.expect(cli.ExitInvalid, ci, "verify", "--signers", b.signers)

	// On A the act counts as before, and B's writer records its own.
	a.expect(cli.ExitOK, a.reader("gate"), "check", deliverable, "--at", "HEAD", "--signers", a.signers)
	b.approve(deliverable, words)
	own := b.lastRecord()
	b.git(gate, "fetch", "-q")
	r = b.expect(cli.ExitOK, gate, "check", deliverable, "--at", "HEAD", "--signers", b.signers)
	mustContain(t, "check after B's own approval", r.out, "matches act "+own[:12], copied)
}

// A release copied from ledger A ends nothing on ledger B: B's approval of
// the same entry stands.
func TestAReleaseCopiedFromAnotherLedgerEndsNothing(t *testing.T) {
	a := newLab(t)
	b := a.another("b")
	b.approve(deliverable, words)
	a.approve(deliverable, words)
	a.mustWrit(a.writer, "release", deliverable, "--words", "drop step 1", "--source", "chat:drop")
	release := a.lastPath()
	b.transplant(a, release)

	gate := b.reader("gate")
	r := b.expect(cli.ExitOK, gate, "check", deliverable, "--at", "HEAD", "--signers", b.signers)
	mustContain(t, "check", r.out, "approved: "+deliverable, "1 record from another ledger", release)
	r = b.expect(cli.ExitInvalid, gate, "verify", "--signers", b.signers)
	mustContain(t, "verify", r.out, "! "+release+": recorded on ledger ")
	a.expect(cli.ExitNotGranted, a.reader("gate"), "check", deliverable, "--at", "HEAD", "--signers", a.signers)
}

// A pin copied from ledger A, for another binder, pins nothing on ledger B:
// B's readers keep the binder B pins, and B's approval stands.
func TestAPinCopiedFromAnotherLedgerPinsNothing(t *testing.T) {
	withFilesBinder(t)
	a := newLab(t)
	b := a.another("b")
	b.approve(deliverable, words)
	a.mustWrit(a.root, a.initArgs("--binder", "files@1")...)
	pin := a.lastPath()
	if !strings.HasPrefix(pin, "pins/") {
		t.Fatalf("A's last record is not its new pin: %s", pin)
	}
	b.transplant(a, pin)

	gate := b.reader("gate")
	r := b.expect(cli.ExitOK, gate, "check", deliverable, "--at", "HEAD", "--signers", b.signers)
	mustContain(t, "check", r.out, "approved: "+deliverable)
	r = b.expect(cli.ExitOK, gate, "status", "--signers", b.signers)
	mustContain(t, "status", r.out, "binder corpus@1 at", "approved  ", "1 record from another ledger", pin)
	r = b.expect(cli.ExitInvalid, gate, "verify", "--signers", b.signers)
	mustContain(t, "verify", r.out, "! "+pin+": recorded on ledger ")
	// B's writer stamps and pins as before.
	b.mustWrit(b.writer, "ratify", notesDecision, "--words", "ratified", "--source", "chat:notes")
}

// A ledger writ 0.2.0 made names itself nowhere, so its records name no
// ledger. Every reader refuses it until a person's writer seals it by running
// writ init again: the new ledger record lists the records already there,
// which keep counting, here only. An act copied from another 0.2.0 ledger
// before the seal is refused the seal, because its commit is not one of this
// corpus, and counts for nothing; one copied after it is not sealed either.
// A gate left on 0.2.0 gives no result on the sealed ledger, never a pass.
func TestSealingALedgerWrit020Made(t *testing.T) {
	old := buildRelease(t, "v0.2.0")
	needTools(t)
	isolate(t)
	root := t.TempDir()
	run020 := func(dir string, args ...string) result {
		t.Helper()
		r := runRelease(t, old, dir, args...)
		if r.code != cli.ExitOK {
			t.Fatalf("writ 0.2.0 %s: %s", strings.Join(args, " "), r)
		}
		return r
	}

	// Two ledgers writ 0.2.0 made, as in the scout's experiment, and a
	// second writer clone of B.
	b := corpusAt(t, root, "b")
	b.key, b.worker = b.keygen("supervisor"), b.keygen("worker")
	b.signers = filepath.Join(root, "agent-home", "signers")
	b.write(b.signers, "trusted-agent "+b.pub(b.key)+"\n")
	run020(b.root, b.initArgs()...)
	b2 := filepath.Join(root, "agent-home", "ledgers", "b-second")
	run020(b.root, "init", "--corpus", b.url, "--dir", b2, "--key", b.key, "--as", "trusted-agent", "--by", "Alex", "--signers", b.signers)
	a := b.another020(old, "a")

	run020(b.writer, "approve", deliverable, "--words", words, "--source", "chat:b")
	run020(b.writer, "ratify", notesDecision, "--words", "ratified", "--source", "chat:notes")
	run020(a.writer, "ratify", workDecision, "--words", "ratify 0003", "--source", "chat:a")
	early := a.lastPath()
	b.transplant(a, early)
	gate := b.reader("gate")
	if r := runRelease(t, old, gate, "check", workDecision, "--at", "HEAD", "--signers", b.signers); r.code != cli.ExitOK {
		t.Fatalf("writ 0.2.0 does not count the copied act, as the scout found it did: %s", r)
	}

	// This writ refuses the ledger until it is sealed, readers and writers.
	r := b.expect(cli.ExitInvalid, gate, "check", deliverable, "--at", "HEAD", "--signers", b.signers)
	mustContain(t, "check before the seal", r.out, "no result: ", "has no ledger record", "writ init again")
	b.expect(cli.ExitInvalid, gate, "verify", "--signers", b.signers)
	r = b.expect(cli.ExitInvalid, b.writer, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
	mustContain(t, "a write before the seal", r.stderr, "has no ledger record")

	// The person's writer seals it.
	r = b.mustWrit(b.root, b.initArgs()...)
	mustContain(t, "init sealing the ledger", r.out, "sealed the ledger: its record seals the 3 records writ 0.2.0 made on it")
	mustContain(t, "init sealing the ledger", r.stderr, "did not seal "+early+": its at_commit ", "is not a commit of this corpus")
	id := b.ledgerID()
	if !strings.Contains(r.out, "ledger "+id[:12]) {
		t.Errorf("init does not name the ledger:\n%s", r.out)
	}
	sealed, err := act.ParseLedger(act.LedgerPath, b.fileOf(act.LedgerPath))
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed.Ledger.Sealed) != 3 || sealed.Ledger.Seals(early) {
		t.Errorf("the ledger record seals %v", sealed.Ledger.Sealed)
	}

	// Every approval B made counts, at depth 1 too; the copied act does not.
	b.git(gate, "fetch", "-q")
	for _, dir := range []string{gate, b.ci("sealed")} {
		r = b.expect(cli.ExitOK, dir, "check", deliverable, notesDecision, "--at", "main", "--signers", b.signers)
		mustContain(t, "check after the seal", r.out, "met: all 2 requirements")
		r = b.expect(cli.ExitNotGranted, dir, "check", workDecision, "--at", "main", "--signers", b.signers)
		mustContain(t, "check of the copied act's entry", r.out, "1 record from another ledger", early, "does not seal it")
	}
	r = b.expect(cli.ExitInvalid, gate, "verify", "--signers", b.signers)
	mustContain(t, "verify after the seal", r.out, "! "+early+": names no ledger")
	r = runRelease(t, old, gate, "check", deliverable, "--at", "HEAD", "--signers", b.signers)
	if r.code != cli.ExitInvalid || !strings.Contains(r.out, "ledger.json: is not part of a writ ledger") {
		t.Errorf("writ 0.2.0 on a sealed ledger: want exit 4, got %s", r)
	}

	// B's other writer, still on writ 0.2.0, records nothing on the sealed
	// ledger. Upgraded, it records an act naming the ledger, with no new
	// init; an init adopts the seal and seals nothing.
	if r := runRelease(t, old, b2, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w"); r.code != cli.ExitInvalid {
		t.Errorf("a writer on writ 0.2.0 records on the sealed ledger: want exit 4, got %s", r)
	}
	b.mustWrit(b2, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
	b.git(gate, "fetch", "-q")
	b.expect(cli.ExitOK, gate, "check", workDecision, "--at", "HEAD", "--signers", b.signers)
	last := strings.Fields(b.git(b2, "log", "-1", "--format=%b", "refs/heads/writ"))[1]
	named := false
	for _, p := range strings.Fields(b.git(b2, "ls-tree", "-r", "--name-only", "refs/heads/writ")) {
		if strings.HasSuffix(p, "/"+last+".json") {
			rec, err := act.Parse(p, b.fileOf(p))
			named = err == nil && rec.Act.Ledger == id
		}
	}
	if !named {
		t.Errorf("the upgraded writer's act %s does not name ledger %s", last, id)
	}
	r = b.mustWrit(b.root, "init", "--corpus", b.url, "--dir", b2, "--key", b.key, "--as", "trusted-agent", "--by", "Alex", "--signers", b.signers)
	if !strings.Contains(r.out, "adopted the existing writ branch") || !strings.Contains(r.out, "ledger "+id[:12]) || strings.Contains(r.out, "sealed") {
		t.Errorf("a second writer does not adopt the seal:\n%s", r)
	}

	// The recovery key sets the copied act aside, and verify passes again.
	rescue := b.withRecoveryKey()
	b.recover(cli.ExitOK, early, rescue)
	b.git(gate, "fetch", "-q")
	b.expect(cli.ExitOK, gate, "verify", "--signers", b.signers)

	// An act copied from A's 0.2.0 ledger after the seal is not sealed either.
	run020(a.writer, "approve", deliverable, "--words", words, "--source", "chat:a")
	late := a.lastPath()
	b.transplant(a, late)
	b.git(gate, "fetch", "-q")
	r = b.expect(cli.ExitOK, gate, "check", deliverable, "--at", "HEAD", "--signers", b.signers)
	mustContain(t, "check after a late copy", r.out, "approved: "+deliverable, late, "does not seal it")
	r = b.expect(cli.ExitInvalid, gate, "verify", "--signers", b.signers)
	mustContain(t, "verify after a late copy", r.out, "! "+late+": names no ledger")
}

// another020 is another as writ 0.2.0, the release old, made it.
func (l *lab) another020(old, name string) *lab {
	l.t.Helper()
	root := filepath.Join(l.root, name)
	if err := os.MkdirAll(root, 0o755); err != nil {
		l.t.Fatal(err)
	}
	o := corpusAt(l.t, root, name)
	o.key, o.worker, o.signers = l.key, l.worker, l.signers
	if r := runRelease(l.t, old, o.root, o.initArgs()...); r.code != cli.ExitOK {
		l.t.Fatalf("writ 0.2.0 init: %s", r)
	}
	return o
}

// A ledger record copied over this ledger's own, with an act from the other
// ledger, is a change to a record: the writer's sync refuses the forge's
// commit and keeps its tip, verify refuses the history, and a gate with a
// file witness refuses the tip. A depth 1 gate without a witness reads the
// tip as it finds it, as it reads a rewind: that is the gap the witness
// closes.
func TestALedgerRecordCopiedOverThisOnesIsRefused(t *testing.T) {
	a := newLab(t)
	b := a.another("b")
	b.approve(deliverable, words)
	tip := b.git(b.writer, "rev-parse", "refs/heads/writ")
	witness := b.gateState("witness")
	b.expect(cli.ExitOK, b.ci("seed"), "verify", "--signers", b.signers, "--seed-witness", witness)

	a.mustWrit(a.writer, "ratify", workDecision, "--words", "ratify 0003", "--source", "chat:a")
	copied := a.lastPath()
	b.handPush("replace-ledger-record", func(dir string) {
		for _, p := range []string{act.LedgerPath, copied} {
			b.write(filepath.Join(dir, filepath.FromSlash(p)), string(a.fileOf(p)))
		}
	})

	r := b.expect(cli.ExitInvalid, b.writer, "sync")
	mustContain(t, "sync", r.stderr, act.LedgerPath+": commit ", "changes it")
	b.mustStayAt(tip)
	r = b.expect(cli.ExitInvalid, b.reader("gate"), "verify", "--signers", b.signers)
	mustContain(t, "verify", r.out, "! "+act.LedgerPath+": commit ", "changes it")
	ci := b.ci("replaced")
	r = b.expect(cli.ExitInvalid, ci, "check", workDecision, "--at", "main", "--signers", b.signers, "--witness", witness)
	mustContain(t, "a witnessed gate", r.out, "no result: ", act.LedgerPath)
	b.expect(cli.ExitOK, ci, "check", workDecision, "--at", "main", "--signers", b.signers)
}

// Two writers of a ledger writ 0.2.0 made may both run writ init to seal it
// at once. The one whose push loses takes the other's ledger record in place
// of its own, so the ledger has one, and both writers record onto it.
func TestTwoWritersSealingAtOnceEndWithOneLedgerRecord(t *testing.T) {
	old := buildRelease(t, "v0.2.0")
	needTools(t)
	isolate(t)
	root := t.TempDir()
	b := corpusAt(t, root, "b")
	b.key, b.worker = b.keygen("supervisor"), b.keygen("worker")
	b.signers = filepath.Join(root, "agent-home", "signers")
	b.write(b.signers, "trusted-agent "+b.pub(b.key)+"\n")
	second := filepath.Join(root, "agent-home", "ledgers", "b-second")
	secondArgs := []string{"init", "--corpus", b.url, "--dir", second, "--key", b.key, "--as", "trusted-agent", "--by", "Alex", "--signers", b.signers}
	for _, args := range [][]string{b.initArgs(), secondArgs, {"-C", b.writer, "approve", deliverable, "--words", words, "--source", "chat:b"}} {
		if r := runRelease(t, old, b.root, args...); r.code != cli.ExitOK {
			t.Fatalf("writ 0.2.0 %s: %s", strings.Join(args, " "), r)
		}
	}

	// The first writer seals the ledger. The forge is put back to before the
	// seal, and the second writer fetches it so; as it pushes its own seal, a
	// hook puts the first writer's seal back on the forge, and its push loses.
	unsealed := b.git(b.root, "--git-dir", b.forge, "rev-parse", "refs/heads/writ")
	b.mustWrit(b.root, b.initArgs()...)
	first := b.git(b.root, "--git-dir", b.forge, "rev-parse", "refs/heads/writ")
	b.git(b.root, "--git-dir", b.forge, "update-ref", "refs/heads/writ", unsealed)
	hook := filepath.Join(second, ".git", "hooks", "pre-push")
	marker := filepath.Join(root, "raced")
	b.write(hook, "#!/bin/sh\n[ -e '"+marker+"' ] && exit 0\n: > '"+marker+"'\n"+
		"git --git-dir '"+b.forge+"' update-ref refs/heads/writ "+first+"\n")
	if err := os.Chmod(hook, 0o755); err != nil {
		t.Fatal(err)
	}

	r := b.mustWrit(b.root, secondArgs...)
	mustContain(t, "the second writer's init", r.out, "another writer sealed the ledger first; took its ledger record", "ledger "+b.ledgerID()[:12])
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the race never ran: the second writer pushed no seal of its own")
	}
	if got := b.git(second, "rev-parse", "refs/heads/writ"); got != first {
		t.Errorf("the second writer's ledger is at %s, not the first writer's seal %s", got, first)
	}
	b.mustWrit(second, "ratify", notesDecision, "--words", "ratified", "--source", "chat:notes")
	b.mustWrit(b.writer, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
	b.expect(cli.ExitOK, b.reader("gate"), "check", deliverable, notesDecision, workDecision, "--at", "HEAD", "--signers", b.signers)
}
