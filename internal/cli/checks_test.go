package cli_test

// These are the design's increment checks, numbered as the design numbers
// them (docs/design.md, "Checks"). Check 2 (the forge refuses a push to the
// ledger branch from a worker credential) and check 4's capture half (words
// found in the captures the writer's operator keeps) need a real forge and a
// real capture store, and are set up there; check 4's mechanism is tested
// below.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
	"github.com/pbleisch/writ/internal/ledger"
)

const checkLine = "    - A person looking at the page can tell which bird is new.\n"

// Check 1: editing a binding field of an approved deliverable makes status
// exit 1. Editing what does not bind does not.
func TestCheck1EditingAnApprovedDeliverableFailsStatus(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, "yes, approve step 1 as written")
	reader := l.reader("ci")

	l.expect(cli.ExitOK, reader, "status", "--signers", l.signers)

	// The plan is the worker's own and binds nothing.
	l.edit("docs/deliverable/lab-feeder-step-one.md", "The worker's own, and it binds nothing.", "Rewritten freely.")
	l.git(reader, "pull", "-q")
	r := l.expect(cli.ExitOK, reader, "status", "--signers", l.signers)
	if !strings.Contains(r.out, "approved  ") {
		t.Errorf("an edit to the unbound plan changed standing:\n%s", r.out)
	}

	l.edit("docs/deliverable/lab-feeder-step-one.md", checkLine, "    - A person can tell which bird is new.\n")
	l.git(reader, "pull", "-q")
	r = l.expect(cli.ExitRevised, reader, "status", "--signers", l.signers)
	if !strings.Contains(r.out, "edited since approval") {
		t.Errorf("status does not say the deliverable was edited:\n%s", r.out)
	}
}

// Check 3: check finds the act matching the deliverable at head, and none after
// a seeded edit. Reverting the edit brings the same grant back, because
// standing attaches to content.
func TestCheck3CheckFindsTheGrantAtHeadAndNoneAfterAnEdit(t *testing.T) {
	l := newLab(t)
	approved := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, "yes, approve step 1 as written")
	gate := l.reader("gate")

	r := l.expect(cli.ExitOK, gate, "check", deliverable, "--at", approved, "--signers", l.signers)
	if !strings.HasPrefix(r.out, "approved: "+deliverable) {
		t.Errorf("first line is not a pass the gate can show: %q", r.out)
	}

	edited := l.edit("docs/deliverable/lab-feeder-step-one.md", "on real data.", "on sample data.")
	l.git(gate, "fetch", "-q")
	r = l.expect(cli.ExitNotGranted, gate, "check", deliverable, "--at", edited, "--signers", l.signers)
	if !strings.HasPrefix(r.out, "not approved: ") {
		t.Errorf("first line does not say why: %q", r.out)
	}

	reverted := l.edit("docs/deliverable/lab-feeder-step-one.md", "on sample data.", "on real data.")
	l.git(gate, "fetch", "-q")
	l.expect(cli.ExitOK, gate, "check", deliverable, "--at", reverted, "--signers", l.signers)

	// The gate's other answers are no result, never a pass.
	l.expect(cli.ExitNotGranted, gate, "check", "deliverable:no-such-thing", "--at", reverted, "--signers", l.signers)
	l.expect(cli.ExitNotGranted, gate, "check", "decision:0003-work-is-committed-through-a-deliverable", "--at", reverted, "--signers", l.signers)
	l.expect(cli.ExitError, gate, "check", deliverable, "--at", reverted)
}

// Check 4's mechanism: verify --sources finds each act's words in the capture
// its source names, up to wrapping, and refuses an act whose words are not
// there.
func TestCheck4WordsMustAppearInTheirSource(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, "yes, approve step 1 as written")
	captures := filepath.Join(l.root, "captures")
	l.write(filepath.Join(captures, "chat", "deliverable-lab-feeder-step-one"),
		"Q: approve step 1?\nA: yes, approve step 1\nas written\n")
	l.expect(cli.ExitOK, l.writer, "verify", "--signers", l.signers, "--sources", captures)

	l.write(filepath.Join(captures, "chat", "deliverable-lab-feeder-step-one"), "A: maybe later\n")
	r := l.expect(cli.ExitInvalid, l.writer, "verify", "--signers", l.signers, "--sources", captures)
	if !strings.Contains(r.out, "words do not appear") {
		t.Errorf("verify does not say what is wrong:\n%s", r.out)
	}
	if err := os.RemoveAll(filepath.Join(captures, "chat")); err != nil {
		t.Fatal(err)
	}
	l.expect(cli.ExitInvalid, l.writer, "verify", "--signers", l.signers, "--sources", captures)
}

// Check 5: CI that checks out one commit and forgets the ledger fetch exits
// non-zero, never green. With the depth-1 ledger fetch the design gives, it
// verifies, because every signature is on the record and not on the history.
func TestCheck5CIWithoutTheLedgerFetchIsNotGreen(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, "yes, approve step 1 as written")
	sha := l.git(l.author, "rev-parse", "HEAD")

	ci := filepath.Join(l.root, "ci")
	l.git(l.root, "init", "-q", ci)
	l.git(ci, "fetch", "-q", "--depth", "1", l.url, sha)
	l.git(ci, "checkout", "-q", "FETCH_HEAD")

	for _, args := range [][]string{
		{"status"},
		{"status", "--signers", l.signers, "--json"},
		{"check", deliverable, "--at", sha, "--signers", l.signers},
		{"verify", "--signers", l.signers},
		{"why", deliverable},
	} {
		r := l.expect(cli.ExitNoLedger, ci, args...)
		if !strings.Contains(r.stderr, "no ledger") {
			t.Errorf("writ %v does not say the ledger is missing: %s", args, r)
		}
	}

	l.git(ci, "fetch", "-q", "--depth", "1", l.url, "refs/heads/writ:refs/heads/writ")
	l.expect(cli.ExitOK, ci, "verify", "--signers", l.signers)
	l.expect(cli.ExitOK, ci, "status", "--at", sha, "--signers", l.signers)
	l.expect(cli.ExitOK, ci, "check", deliverable, "--at", sha, "--signers", l.signers)
}

// Check 6: an act signed by a key not on the list is refused, and so is a
// tampered one. The worker here has write access to the forge, as every
// worker does until the branch is protected.
func TestCheck6ForeignAndTamperedActsAreRefused(t *testing.T) {
	l := newLab(t)
	approved := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, "yes, approve step 1 as written")

	t.Run("signed by a worker's key", func(t *testing.T) {
		worker := l.reader("worker-forges")
		forged := act.Act{V: act.Version, Ledger: l.ledgerID(), Kind: act.Grant, Verb: act.Ratify, Entry: "decision:0003-work-is-committed-through-a-deliverable",
			Hash: l.mustWrit(l.writer, "hash", "decision:0003-work-is-committed-through-a-deliverable").out[:71], Binder: "corpus@1",
			AtCommit: approved, At: "2026-12-06T09:00:00Z", By: "Alex", RecordedBy: "trusted-agent",
			Words: "ratify 0003", Source: "chat:nothing"}
		l.pushAct(worker, forged, l.worker, act.Sig{})

		gate := l.reader("gate-6a")
		r := l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers)
		if !strings.Contains(r.out, "not on the signer list") {
			t.Errorf("verify does not name the unlisted key:\n%s", r.out)
		}
		l.expect(cli.ExitInvalid, gate, "check", deliverable, "--at", approved, "--signers", l.signers)
		l.expect(cli.ExitInvalid, gate, "status", "--signers", l.signers)
		// Without a list, the forged act is intact under its own key: status
		// alone cannot tell, which is why the gate always passes --signers.
		l.expect(cli.ExitOK, gate, "status")
		l.undoForge(worker)
	})

	t.Run("tampered after signing", func(t *testing.T) {
		worker := l.reader("worker-tampers")
		l.git(worker, "checkout", "-q", "writ")
		files := strings.Fields(l.git(worker, "ls-files", "acts"))
		path := filepath.Join(worker, files[0])
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// Keep the path, change the words: the id no longer names the content.
		l.write(path, strings.Replace(string(data), "as written", "with any changes", 1))
		l.git(worker, "commit", "-q", "-am", "tamper")
		l.git(worker, "push", "-q", "origin", "writ")

		gate := l.reader("gate-6b")
		r := l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers)
		if !strings.Contains(r.out, "changes it") {
			t.Errorf("verify does not report the edited act:\n%s", r.out)
		}
		l.expect(cli.ExitInvalid, gate, "check", deliverable, "--at", approved, "--signers", l.signers)

		// The same tamper with the path renamed to match passes the id check
		// and fails the signature.
		l.git(worker, "reset", "-q", "--hard", "HEAD~1")
		l.git(worker, "push", "-q", "--force", "origin", "writ")
		rec := l.readAct(worker, files[0])
		rec.Act.Words = "with any changes"
		l.pushAct(worker, rec.Act, "", rec.Sig)
		gate2 := l.reader("gate-6c")
		r = l.expect(cli.ExitInvalid, gate2, "verify", "--signers", l.signers)
		if !strings.Contains(r.out, "signature does not verify") {
			t.Errorf("verify does not report the bad signature:\n%s", r.out)
		}
	})
}

// Check 7: a forced, rewound tip fed to a reader with --since is refused, and
// so is a tip that descends from the witness but deletes an act.
func TestCheck7ARewoundTipIsRefusedWithSince(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, "yes, approve step 1 as written")
	first := l.git(l.writer, "rev-parse", "refs/heads/writ")
	l.mustWrit(l.writer, "ratify", "decision:0001-notes-live-in-a-corpus",
		"--words", "adopt the corpus layout", "--source", "decision:0001")
	witness := l.git(l.writer, "rev-parse", "refs/heads/writ")

	gate := l.reader("gate")
	l.expect(cli.ExitOK, gate, "verify", "--signers", l.signers, "--since", witness)

	// Someone with a forge credential forces the branch back.
	l.git(l.root, "--git-dir", l.forge, "update-ref", "refs/heads/writ", first)
	l.git(gate, "fetch", "-q", "--force")
	r := l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers, "--since", witness)
	if !strings.Contains(r.out, "rewound") {
		t.Errorf("verify does not say the ledger was rewound:\n%s", r.out)
	}

	// The writer restores the lost act on its next sync, and says so.
	s := l.mustWrit(l.writer, "sync")
	if !strings.Contains(s.stderr, "moved backwards") {
		t.Errorf("sync did not report the rewind: %s", s)
	}
	l.git(gate, "fetch", "-q")
	l.expect(cli.ExitOK, gate, "verify", "--signers", l.signers, "--since", witness)

	// A descendant of the witness that removes an act is refused too.
	worker := l.reader("worker")
	l.git(worker, "checkout", "-q", "writ")
	files := strings.Fields(l.git(worker, "ls-files", "acts"))
	l.git(worker, "rm", "-q", files[0])
	l.git(worker, "commit", "-q", "-m", "drop an act")
	l.git(worker, "push", "-q", "origin", "writ")
	l.git(gate, "fetch", "-q")
	r = l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers, "--since", witness)
	if !strings.Contains(r.out, "removes it") {
		t.Errorf("verify does not report the removed act:\n%s", r.out)
	}

	// A witness the reader does not have cannot rule out a rewind.
	l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers, "--since", strings.Repeat("ab", 20))
}

// pushAct commits an act file to the forge's ledger from a clone, as a worker
// with a forge credential could. With key, the act is signed by it; with s,
// that signature is used as it is.
func (l *lab) pushAct(clone string, a act.Act, key string, s act.Sig) {
	l.t.Helper()
	if key != "" {
		s = l.sign(key, a.Canonical())
	}
	rec := act.Record{Act: a, Sig: s}
	if !l.onBranch(clone, "writ") {
		l.git(clone, "checkout", "-q", "writ")
	}
	l.write(filepath.Join(clone, filepath.FromSlash(a.Path())), string(rec.File()))
	l.git(clone, "add", "-A")
	l.git(clone, "commit", "-q", "-m", "an act nobody listed")
	l.git(clone, "push", "-q", "origin", "writ")
}

// sign signs bytes as an act is signed, with the given key file.
func (l *lab) sign(key string, data []byte) act.Sig {
	l.t.Helper()
	return l.signUnder(key, act.Namespace, data)
}

// signUnder signs bytes under namespace with the given key file, as writ
// does.
func (l *lab) signUnder(key, namespace string, data []byte) act.Sig {
	l.t.Helper()
	k, err := ledger.SigningKey(key)
	if err != nil {
		l.t.Fatal(err)
	}
	s, err := ledger.Sign(k, namespace, data)
	if err != nil {
		l.t.Fatal(err)
	}
	return s
}

func (l *lab) onBranch(clone, branch string) bool {
	return l.git(clone, "rev-parse", "--abbrev-ref", "HEAD") == branch
}

// undoForge resets the forge's ledger to what the writer has, as cleaning up
// after a forged push would.
func (l *lab) undoForge(clone string) {
	l.t.Helper()
	tip := l.git(l.writer, "rev-parse", "refs/heads/writ")
	l.git(l.root, "--git-dir", l.forge, "update-ref", "refs/heads/writ", tip)
	_ = clone
}

func (l *lab) readAct(clone, path string) act.Record {
	l.t.Helper()
	data, err := os.ReadFile(filepath.Join(clone, filepath.FromSlash(path)))
	if err != nil {
		l.t.Fatal(err)
	}
	rec, err := act.Parse(path, data)
	if err != nil {
		l.t.Fatal(err)
	}
	return rec
}

// Check 8: a gate that keeps a file witness refuses, from a depth 1 fetch, a
// tip that lost a file it accepted: here a rewind that drops a release, which
// brings back the grant the release ended. Without the witness that tip
// passes, and verify --since cannot run at depth 1.
func TestCheck8AFileWitnessRefusesARewindAtDepth1(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, "yes, approve step 1 as written")
	l.mustWrit(l.writer, "ratify", "decision:0001-notes-live-in-a-corpus",
		"--words", "ratified: notes live in a corpus", "--source", "chat:ratify")
	beforeRelease := l.git(l.writer, "rev-parse", "refs/heads/writ")
	l.mustWrit(l.writer, "release", deliverable, "--words", "release step 1", "--source", "chat:release")
	release := l.git(l.writer, "diff-tree", "-r", "--name-only", "--no-commit-id", "refs/heads/writ")

	// The gate seeds its witness once, from a tip it trusts.
	witness := l.gateState("witness")
	ci := l.ci("seed")
	if l.git(ci, "rev-parse", "--is-shallow-repository") != "true" {
		t.Fatal("the CI clone is not shallow")
	}
	l.expect(cli.ExitOK, ci, "verify", "--signers", l.signers, "--seed-witness", witness)
	l.expect(cli.ExitNotGranted, ci, "check", deliverable, "--at", "main", "--signers", l.signers, "--witness", witness)
	seeded := l.read(witness)
	if !strings.Contains(seeded, " "+release+"\n") {
		t.Fatalf("the witness does not list the release %s:\n%s", release, seeded)
	}

	// Someone with a forge credential rewinds the branch past the release.
	l.git(l.root, "--git-dir", l.forge, "update-ref", "refs/heads/writ", beforeRelease)
	ci = l.ci("after-rewind")
	r := l.expect(cli.ExitOK, ci, "check", deliverable, "--at", "main", "--signers", l.signers)
	if !strings.HasPrefix(r.out, "approved: ") {
		t.Fatalf("without a witness the rewind should read as approved, the gap the witness closes:\n%s", r)
	}
	l.expect(cli.ExitOK, ci, "verify", "--signers", l.signers)
	l.expect(cli.ExitInvalid, ci, "verify", "--signers", l.signers, "--since", l.git(l.writer, "rev-parse", "refs/heads/writ"))

	r = l.expect(cli.ExitInvalid, ci, "check", deliverable, "--at", "main", "--signers", l.signers, "--witness", witness)
	if !strings.HasPrefix(r.out, "no result: ") || !strings.Contains(r.out, release) || !strings.Contains(r.out, "lacks it") {
		t.Errorf("check does not name the lost release:\n%s", r)
	}
	r = l.expect(cli.ExitInvalid, ci, "status", "--at", "main", "--signers", l.signers, "--witness", witness)
	if !strings.Contains(r.out, "! "+release) {
		t.Errorf("status does not name the lost release:\n%s", r)
	}
	l.expect(cli.ExitInvalid, ci, "verify", "--signers", l.signers, "--witness", witness, "--update-witness")
	if got := l.read(witness); got != seeded {
		t.Errorf("a refused tip rewrote the witness:\n%s", got)
	}

	// The writer's next sync restores the release, and the gate accepts again.
	l.mustWrit(l.writer, "sync")
	ci = l.ci("restored")
	l.expect(cli.ExitNotGranted, ci, "check", deliverable, "--at", "main", "--signers", l.signers, "--witness", witness)
	l.expect(cli.ExitOK, ci, "verify", "--signers", l.signers, "--witness", witness, "--update-witness")
}

// ci makes a fresh depth 1 fetch of the corpus and the ledger, as a CI job
// does on each run.
func (l *lab) ci(name string) string {
	l.t.Helper()
	dir := filepath.Join(l.root, "ci", name)
	l.git(l.root, "init", "-q", dir)
	l.git(dir, "fetch", "-q", "--depth", "1", l.url, "refs/heads/writ:refs/heads/writ", "refs/heads/main:refs/heads/main")
	return dir
}

// gateState is a path in the directory a gate keeps between runs, which only
// the gate writes. The directory exists; the file does not.
func (l *lab) gateState(name string) string {
	l.t.Helper()
	dir := filepath.Join(l.root, "gate-state")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		l.t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

func (l *lab) read(path string) string {
	l.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		l.t.Fatal(err)
	}
	return string(b)
}
