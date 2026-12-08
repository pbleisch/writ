package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/cli"
)

// handPush commits a change to the forge's ledger branch from a fresh clone,
// as anyone who can push the branch could, and returns the new commit.
func (l *lab) handPush(name string, change func(dir string)) string {
	l.t.Helper()
	hand := l.reader(name)
	l.git(hand, "checkout", "-q", "writ")
	change(hand)
	l.git(hand, "add", "-A")
	l.git(hand, "commit", "-q", "-m", "a hand commit: "+name)
	l.git(hand, "push", "-q", "origin", "writ")
	return l.git(hand, "rev-parse", "HEAD")
}

// approvalPath is the file of the act on the writer's tip.
func (l *lab) approvalPath() string {
	l.t.Helper()
	return l.pathOf(strings.Fields(l.git(l.writer, "log", "-1", "--format=%b", "refs/heads/writ"))[1])
}

// mustStayAt requires the writer clone's ledger branch to still be tip.
func (l *lab) mustStayAt(tip string) {
	l.t.Helper()
	if got := l.git(l.writer, "rev-parse", "refs/heads/writ"); got != tip {
		l.t.Errorf("the writer clone's branch moved to %s after a refusal; it was %s", got, tip)
	}
}

// A forge commit on top of the writer's tip that changes an act already on
// the ledger is refused, by path and commit, and the clone stays at its tip.
// It stays refused on every later sync, and the writer records nothing.
func TestSyncRefusesAForgeCommitThatChangesAnAct(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)
	approval := l.approvalPath()
	tip := l.git(l.writer, "rev-parse", "refs/heads/writ")
	changed := l.handPush("change", func(dir string) {
		l.write(filepath.Join(dir, filepath.FromSlash(approval)), string(l.forgedCopy(approval)))
	})

	for range 2 {
		r := l.expect(cli.ExitInvalid, l.writer, "sync")
		mustContain(t, "sync", r.stderr, "refusing the forge's ledger", approval, "commit "+changed[:12]+" changes it", "stays at "+tip[:12])
		if strings.Contains(r.out, "in step") {
			t.Errorf("sync calls a refused forge in step:\n%s", r)
		}
		l.mustStayAt(tip)
	}
	r := l.expect(cli.ExitInvalid, l.writer, "ratify", notesDecision, "--words", "ratified", "--source", "chat:n")
	mustContain(t, "the writer", r.stderr, "could not be brought in step with the forge", approval, "changes it")
	l.mustStayAt(tip)
}

// A forge commit that removes an act is refused the same way.
func TestSyncRefusesAForgeCommitThatRemovesAnAct(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)
	approval := l.approvalPath()
	tip := l.git(l.writer, "rev-parse", "refs/heads/writ")
	removed := l.handPush("remove", func(dir string) {
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(approval))); err != nil {
			t.Fatal(err)
		}
	})

	r := l.expect(cli.ExitInvalid, l.writer, "sync")
	mustContain(t, "sync", r.stderr, approval, "commit "+removed[:12]+" removes it")
	l.mustStayAt(tip)
}

// A clone with an unpublished act whose forge gained a commit that changes
// an act is refused too: it does not re-apply its act onto that tip.
func TestSyncRefusesToReplayOntoAForgeThatChangedAnAct(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)
	approval := l.approvalPath()
	marker := filepath.Join(l.root, "offline")
	l.write(filepath.Join(l.writer, ".git", "hooks", "pre-push"), "#!/bin/sh\n[ -e '"+marker+"' ] && exit 1\nexit 0\n")
	if err := os.Chmod(filepath.Join(l.writer, ".git", "hooks", "pre-push"), 0o755); err != nil {
		t.Fatal(err)
	}
	l.write(marker, "")
	l.expect(cli.ExitRefused, l.writer, "ratify", notesDecision, "--words", "ratified", "--source", "chat:n")
	tip := l.git(l.writer, "rev-parse", "refs/heads/writ")

	changed := l.handPush("change", func(dir string) {
		l.write(filepath.Join(dir, filepath.FromSlash(approval)), string(l.forgedCopy(approval)))
	})
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	r := l.expect(cli.ExitInvalid, l.writer, "sync")
	mustContain(t, "sync", r.stderr, approval, "commit "+changed[:12]+" changes it")
	if strings.Contains(r.out, "re-applied") {
		t.Errorf("sync re-applied onto a refused forge:\n%s", r)
	}
	l.mustStayAt(tip)
}

// A forge that moved forward by adding acts is adopted as before. So is a
// change to a file that is not a record, which this check leaves to
// verification.
func TestSyncAdoptsAForgeThatOnlyAddsActs(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)
	other := filepath.Join(l.root, "second-writer")
	l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", other, "--key", l.key,
		"--as", "trusted-agent", "--by", "Alex", "--signers", l.signers)
	l.mustWrit(other, "ratify", notesDecision, "--words", "ratified", "--source", "chat:n")
	forge := l.git(other, "rev-parse", "refs/heads/writ")

	r := l.mustWrit(l.writer, "sync")
	mustContain(t, "sync", r.out, "in step", forge[:12])
	l.mustStayAt(forge)
	r = l.expect(cli.ExitOK, l.writer, "verify", "--signers", l.signers)
	mustContain(t, "verify", r.out, "verified 2 acts")

	readme := l.handPush("readme", func(dir string) {
		l.write(filepath.Join(dir, "README.md"), "the ledger, edited by hand\n")
	})
	l.mustWrit(l.writer, "sync")
	l.mustStayAt(readme)
}
