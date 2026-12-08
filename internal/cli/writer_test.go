package cli_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/cli"
)

const words = "yes, approve step 1 as written"

// The writer records only from the clone writ init made: not from a clone a
// worker has, not from a linked worktree of the writer clone, and not from a
// copy of it.
func TestTheWriterRefusesToRecordOutsideItsClone(t *testing.T) {
	l := newLab(t)
	args := []string{"approve", deliverable, "--words", words, "--source", "chat:x"}

	r := l.expect(cli.ExitRefused, l.author, args...)
	if !strings.Contains(r.stderr, "not a writer clone") {
		t.Errorf("the refusal does not say why: %s", r)
	}

	wt := filepath.Join(l.root, "worktree-of-writer")
	l.git(l.writer, "worktree", "add", "-q", "--detach", wt)
	r = l.expect(cli.ExitRefused, wt, args...)
	if !strings.Contains(r.stderr, "linked worktree") {
		t.Errorf("the refusal does not say why: %s", r)
	}

	copied := filepath.Join(l.root, "copy-of-writer")
	if out, err := exec.Command("cp", "-R", l.writer, copied).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v %s", err, out)
	}
	r = l.expect(cli.ExitRefused, copied, args...)
	if !strings.Contains(r.stderr, "writer clone is") {
		t.Errorf("the refusal does not say why: %s", r)
	}

	l.expect(cli.ExitRefused, l.author, "sync")
	l.expect(cli.ExitOK, l.writer, args...)
}

// An entry whose kind binds nothing, or that has no schema, cannot be granted,
// because a hash over nothing would survive every edit.
func TestNothingIsGrantedThatBindsNothing(t *testing.T) {
	l := newLab(t)
	l.write(filepath.Join(l.author, "docs", "note", "loose.md"), "---\nid: loose\n---\n\nA kind with no schema.\n")
	l.git(l.author, "add", "-A")
	l.git(l.author, "commit", "-q", "-m", "a schemaless entry")
	l.git(l.author, "push", "-q", "origin", "main")

	for _, entry := range []string{"thread:feeder-demoable", "document:model", "note:loose"} {
		r := l.expect(cli.ExitRefused, l.writer, "approve", entry, "--words", "w", "--source", "s")
		if !strings.Contains(r.stderr, "cannot be granted") {
			t.Errorf("%s: the refusal does not say why: %s", entry, r)
		}
		l.expect(cli.ExitRefused, l.author, "hash", entry)
	}
	l.expect(cli.ExitRefused, l.writer, "approve", "deliverable:no-such-thing", "--words", "w", "--source", "s")
	l.expect(cli.ExitError, l.writer, "approve", deliverable, "--source", "s")
	l.expect(cli.ExitError, l.writer, "approve", deliverable, "--words", "w")
}

// The hash writ records is the hash kept computes (golden lab.status.json).
func TestTheRecordedHashIsKeptsHash(t *testing.T) {
	l := newLab(t)
	const kept = "sha256:857008ce09fe04fb60aa37056f0f4b369fcf443543191d40b1fa7a9c03d9ce01"
	r := l.mustWrit(l.author, "hash", deliverable)
	if strings.TrimSpace(r.out) != kept {
		t.Fatalf("writ hash = %s, kept says %s", r.out, kept)
	}
	if out := l.approve(deliverable, words).out; !strings.Contains(out, kept) {
		t.Errorf("approve did not record kept's hash:\n%s", out)
	}
}

// Approving content already approved records nothing.
func TestApprovingTheSameContentTwiceRecordsOneAct(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)
	r := l.approve(deliverable, words)
	if !strings.Contains(r.out, "already approved") {
		t.Errorf("a second approve did not say it changed nothing:\n%s", r.out)
	}
	if n := len(strings.Fields(l.git(l.writer, "ls-tree", "-r", "--name-only", "writ", "acts"))); n != 1 {
		t.Errorf("the ledger holds %d acts, want 1", n)
	}
}

// Release ends standing whatever the content says, an edit does not bring it
// back, and a new approval can.
func TestReleaseEndsStanding(t *testing.T) {
	l := newLab(t)
	l.expect(cli.ExitRefused, l.writer, "release", deliverable, "--words", "w", "--source", "s")
	l.approve(deliverable, words)
	l.mustWrit(l.writer, "release", deliverable, "--words", "drop step 1", "--source", "chat:drop")

	reader := l.reader("r")
	r := l.expect(cli.ExitOK, reader, "status", "--signers", l.signers)
	if !strings.Contains(r.out, "released") {
		t.Errorf("status does not show the release:\n%s", r.out)
	}
	l.edit("docs/deliverable/lab-feeder-step-one.md", "on real data.", "on sample data.")
	l.git(reader, "pull", "-q")
	l.expect(cli.ExitOK, reader, "status", "--signers", l.signers)
	head := l.git(reader, "rev-parse", "HEAD")
	l.expect(cli.ExitNotGranted, reader, "check", deliverable, "--at", head, "--signers", l.signers)

	l.approve(deliverable, "approve the sample-data version")
	l.git(reader, "fetch", "-q")
	l.expect(cli.ExitOK, reader, "check", deliverable, "--at", head, "--signers", l.signers)

	r = l.mustWrit(reader, "why", deliverable)
	if strings.Count(r.out, "act ") != 3 || !strings.Contains(r.out, "released") {
		t.Errorf("why does not list the three acts in order:\n%s", r.out)
	}
}

// A lost push is answered by fetching and re-applying this clone's own
// unpublished act on the forge's new tip; nothing is lost and nothing is
// forced. Here a pre-push hook makes the first push fail, and a second writer
// clone records an act meanwhile.
func TestALostPushIsReappliedOnTheNewTip(t *testing.T) {
	l := newLab(t)
	marker := filepath.Join(l.root, "offline")
	l.write(filepath.Join(l.writer, ".git", "hooks", "pre-push"), "#!/bin/sh\n[ -e '"+marker+"' ] && exit 1\nexit 0\n")
	if err := os.Chmod(filepath.Join(l.writer, ".git", "hooks", "pre-push"), 0o755); err != nil {
		t.Fatal(err)
	}

	other := filepath.Join(l.root, "second-writer")
	l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", other, "--key", l.key,
		"--as", "trusted-agent", "--by", "Alex", "--signers", l.signers)

	l.write(marker, "")
	r := l.expect(cli.ExitRefused, l.writer, "approve", deliverable, "--words", words, "--source", "chat:a")
	if !strings.Contains(r.stderr, "not on the forge") {
		t.Errorf("approve did not report the unpublished act: %s", r)
	}
	if s := l.writ(l.writer, "status"); !strings.Contains(s.stderr, "forge does not have") {
		t.Errorf("status in the writer clone does not warn about the unpublished act: %s", s)
	}

	l.mustWrit(other, "ratify", "decision:0001-notes-live-in-a-corpus", "--words", "adopt it", "--source", "decision:0001")

	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	r = l.mustWrit(l.writer, "sync")
	if !strings.Contains(r.out, "re-applied 1") {
		t.Errorf("sync did not re-apply the unpublished act:\n%s", r)
	}
	reader := l.reader("after")
	r = l.expect(cli.ExitOK, reader, "verify", "--signers", l.signers)
	if !strings.Contains(r.out, "verified 2 acts") {
		t.Errorf("the forge does not hold both acts:\n%s", r.out)
	}
	if parents := l.git(reader, "log", "--format=%p", "origin/writ"); strings.Contains(parents, " ") {
		t.Errorf("a replay made a merge commit; history should stay linear:\n%s", parents)
	}
}

// When the forge lost acts this clone had published and another writer added
// one on the rewound tip, sync commits the union: both acts survive.
func TestAForgeThatLostPublishedActsIsUnited(t *testing.T) {
	l := newLab(t)
	start := l.git(l.writer, "rev-parse", "refs/heads/writ")
	l.approve(deliverable, words)

	// The forge is forced back, and a second writer records onto that tip.
	l.git(l.root, "--git-dir", l.forge, "update-ref", "refs/heads/writ", start)
	other := filepath.Join(l.root, "second-writer")
	l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", other, "--key", l.key,
		"--as", "trusted-agent", "--by", "Alex", "--signers", l.signers)
	l.mustWrit(other, "ratify", "decision:0001-notes-live-in-a-corpus", "--words", "adopt it", "--source", "decision:0001")

	r := l.mustWrit(l.writer, "sync")
	if !strings.Contains(r.stderr, "union") {
		t.Errorf("sync did not say it united the ledger: %s", r)
	}
	reader := l.reader("after")
	r = l.expect(cli.ExitOK, reader, "verify", "--signers", l.signers)
	if !strings.Contains(r.out, "verified 2 acts") {
		t.Errorf("the union lost an act:\n%s", r.out)
	}
}

// status --json is the machine-facing document.
func TestStatusJSON(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)
	reader := l.reader("r")
	r := l.expect(cli.ExitOK, reader, "status", "--json", "--signers", l.signers)
	var doc struct {
		Schema  string `json:"schema"`
		Exit    int    `json:"exit"`
		Signers bool   `json:"signers_checked"`
		Entries []struct {
			Entry string `json:"entry"`
			State string `json:"state"`
			Word  string `json:"word"`
			Hash  string `json:"hash"`
			Act   *struct {
				Words  string `json:"words"`
				Source string `json:"source"`
			} `json:"act"`
		} `json:"entries"`
	}
	if err := json.Unmarshal([]byte(r.out), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, r.out)
	}
	if doc.Schema != "writ/status/v2" || doc.Exit != 0 || !doc.Signers {
		t.Errorf("header: %+v", doc)
	}
	found := false
	for _, e := range doc.Entries {
		if e.Entry == deliverable {
			found = true
			if e.State != "granted" || e.Word != "approved" || e.Act == nil || e.Act.Words != words {
				t.Errorf("deliverable entry: %+v", e)
			}
		}
		if strings.HasPrefix(e.Entry, "thread:") {
			t.Errorf("status lists %s, whose kind binds nothing", e.Entry)
		}
	}
	if !found {
		t.Errorf("no deliverable in %s", r.out)
	}
}

// A clone of the forge brings the ledger branch with no configuration; a
// clone made before the ledger existed has none until it fetches, and says so.
func TestAPlainCloneReadsTheLedger(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)
	l.expect(cli.ExitNoLedger, l.author, "status")
	l.git(l.author, "fetch", "-q")
	l.expect(cli.ExitOK, l.author, "status", "--signers", l.signers)
	fresh := l.reader("fresh")
	before := l.git(fresh, "config", "--list", "--local")
	r := l.expect(cli.ExitOK, fresh, "status", "--signers", l.signers)
	if !strings.Contains(r.out, "approved") {
		t.Errorf("a fresh clone does not see the approval:\n%s", r.out)
	}
	if after := l.git(fresh, "config", "--list", "--local"); after != before {
		t.Errorf("reading changed git configuration:\n%s\nbecame\n%s", before, after)
	}
}
