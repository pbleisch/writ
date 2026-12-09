package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
)

// A tip that only adds acts passes a witness, and --update-witness then
// lists every file of it.
func TestAWitnessAcceptsATipThatOnlyAddsActs(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, "yes, approve step 1 as written")
	witness := l.gateState("witness")
	l.expect(cli.ExitOK, l.ci("seed"), "verify", "--signers", l.signers, "--seed-witness", witness)
	seeded := l.read(witness)

	l.approve("decision:0003-work-is-committed-through-a-deliverable", "approve 0003")
	ci := l.ci("added")
	l.expect(cli.ExitOK, ci, "check", deliverable, "--at", "main", "--signers", l.signers, "--witness", witness)
	l.expect(cli.ExitOK, ci, "status", "--at", "main", "--signers", l.signers, "--witness", witness)
	r := l.expect(cli.ExitOK, ci, "verify", "--signers", l.signers, "--witness", witness)
	if !strings.Contains(r.out, "holds every file the witness lists") {
		t.Errorf("verify does not say the witness held:\n%s", r)
	}
	if got := l.read(witness); got != seeded {
		t.Errorf("verify without --update-witness rewrote the witness:\n%s", got)
	}

	r = l.expect(cli.ExitOK, ci, "verify", "--signers", l.signers, "--witness", witness, "--update-witness")
	if !strings.Contains(r.out, "updated the file witness") {
		t.Errorf("verify does not say it updated the witness:\n%s", r)
	}
	var want strings.Builder
	for line := range strings.SplitSeq(l.git(ci, "ls-tree", "-r", "--full-tree", "writ"), "\n") {
		meta, path, _ := strings.Cut(line, "\t")
		want.WriteString(strings.Fields(meta)[2] + " " + path + "\n")
	}
	if got := l.read(witness); got != want.String() {
		t.Errorf("the updated witness is not the tip's files, sorted by path:\ngot:\n%swant:\n%s", got, want.String())
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(seeded, "\n"), "\n") {
		if !strings.Contains(l.read(witness), line+"\n") {
			t.Errorf("the updated witness lost %s", line)
		}
	}
}

// A witnessed path holding other bytes is refused, even on a branch rebuilt
// as one fresh commit, which every other check accepts.
func TestAWitnessRefusesAChangedFile(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, "yes, approve step 1 as written")
	witness := l.gateState("witness")
	l.expect(cli.ExitOK, l.ci("seed"), "verify", "--signers", l.signers, "--seed-witness", witness)

	hand := l.reader("hand")
	l.git(hand, "checkout", "-q", "writ")
	l.write(filepath.Join(hand, "README.md"), "Other words.\n")
	l.git(hand, "checkout", "-q", "--orphan", "rewritten")
	l.git(hand, "add", "-A")
	l.git(hand, "commit", "-q", "-m", "start the writ ledger")
	l.git(hand, "push", "-q", "--force", "origin", "rewritten:writ")

	ci := l.ci("rewritten")
	l.expect(cli.ExitOK, ci, "check", deliverable, "--at", "main", "--signers", l.signers)
	l.expect(cli.ExitOK, ci, "verify", "--signers", l.signers)
	r := l.expect(cli.ExitInvalid, ci, "check", deliverable, "--at", "main", "--signers", l.signers, "--witness", witness)
	if !strings.Contains(r.out, "README.md: the ledger tip holds blob") || !strings.Contains(r.out, "changed after this gate accepted it") {
		t.Errorf("check does not name the changed file:\n%s", r)
	}
	l.expect(cli.ExitInvalid, ci, "status", "--at", "main", "--signers", l.signers, "--witness", witness, "--json")
	l.expect(cli.ExitInvalid, ci, "verify", "--signers", l.signers, "--witness", witness)
}

// A witness that is missing, unreadable or malformed is an error, never a
// fresh start, and no reader creates one in its place.
func TestAMissingOrBrokenWitnessIsRefused(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, "yes, approve step 1 as written")
	ci := l.ci("gate")
	missing := l.gateState("witness")
	for _, args := range [][]string{
		{"check", deliverable, "--at", "main", "--signers", l.signers, "--witness", missing},
		{"status", "--at", "main", "--signers", l.signers, "--witness", missing},
		{"verify", "--signers", l.signers, "--witness", missing},
		{"verify", "--signers", l.signers, "--witness", missing, "--update-witness"},
	} {
		r := l.expect(cli.ExitError, ci, args...)
		if !strings.Contains(r.stderr, "file witness") || !strings.Contains(r.stderr, "--seed-witness") {
			t.Errorf("writ %v does not say how a witness is started: %s", args, r)
		}
		if _, err := os.Stat(missing); err == nil {
			t.Fatalf("writ %v created the witness", args)
		}
	}

	good := l.gateState("good")
	l.expect(cli.ExitOK, ci, "verify", "--signers", l.signers, "--seed-witness", good)
	first, _, _ := strings.Cut(l.read(good), "\n")
	for name, content := range map[string]string{
		"empty":        "",
		"cut short":    strings.TrimSuffix(l.read(good), "\n"),
		"not a line":   "README.md\n",
		"not a blob":   "zz " + first[strings.Index(first, " ")+1:] + "\n",
		"named twice":  first + "\n" + first + "\n",
		"a blank line": first + "\n\n",
	} {
		path := l.gateState(strings.ReplaceAll(name, " ", "-"))
		l.write(path, content)
		r := l.expect(cli.ExitError, ci, "check", deliverable, "--at", "main", "--signers", l.signers, "--witness", path)
		if !strings.Contains(r.stderr, "file witness") {
			t.Errorf("a witness %s: %s", name, r)
		}
	}
	if err := os.Chmod(good, 0); err == nil && os.Getuid() != 0 {
		l.expect(cli.ExitError, ci, "check", deliverable, "--at", "main", "--signers", l.signers, "--witness", good)
	}
}

// A witness is started only by --seed-witness, from a ledger that verifies,
// and never over one that exists.
func TestAWitnessIsSeededOnlyWhenAsked(t *testing.T) {
	l := newLab(t)
	approved := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, "yes, approve step 1 as written")
	ci := l.ci("gate")
	witness := l.gateState("witness")

	l.expect(cli.ExitOK, ci, "verify", "--signers", l.signers)
	l.expect(cli.ExitOK, ci, "check", deliverable, "--at", "main", "--signers", l.signers)
	if entries, _ := os.ReadDir(filepath.Dir(witness)); len(entries) != 0 {
		t.Fatalf("a reader without --seed-witness wrote %v", entries)
	}
	l.expect(cli.ExitError, ci, "verify", "--signers", l.signers, "--update-witness")
	l.expect(cli.ExitError, ci, "verify", "--signers", l.signers, "--witness", witness, "--seed-witness", witness)

	r := l.expect(cli.ExitOK, ci, "verify", "--signers", l.signers, "--seed-witness", witness)
	if !strings.Contains(r.out, "seeded the file witness") {
		t.Errorf("verify does not say it seeded the witness:\n%s", r)
	}
	seeded := l.read(witness)

	l.approve("decision:0003-work-is-committed-through-a-deliverable", "approve 0003")
	ci = l.ci("later")
	r = l.expect(cli.ExitError, ci, "verify", "--signers", l.signers, "--seed-witness", witness)
	if !strings.Contains(r.stderr, "already exists") {
		t.Errorf("a second seed does not say the witness exists: %s", r)
	}
	if got := l.read(witness); got != seeded {
		t.Errorf("a second seed rewrote the witness:\n%s", got)
	}

	// A ledger that fails verification seeds nothing.
	worker := l.reader("worker")
	forged := act.Act{V: act.Version, Ledger: l.ledgerID(), Kind: act.Grant, Verb: act.Ratify, Entry: "decision:0001-notes-live-in-a-corpus",
		Hash: l.mustWrit(l.writer, "hash", "decision:0001-notes-live-in-a-corpus").out[:71], Binder: "corpus@1",
		AtCommit: approved, At: "2026-12-06T09:00:00Z", By: "Alex", RecordedBy: "trusted-agent",
		Words: "ratify 0001", Source: "chat:nothing"}
	l.pushAct(worker, forged, l.worker, act.Sig{})
	fresh := l.gateState("fresh")
	l.expect(cli.ExitInvalid, l.ci("forged"), "verify", "--signers", l.signers, "--seed-witness", fresh)
	if _, err := os.Stat(fresh); err == nil {
		t.Error("a ledger that fails verification seeded a witness")
	}
}
