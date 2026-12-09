package cli_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
)

// filesBin is a directory holding writ-binder-files, built once for every
// test that needs an external binder.
var filesBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "writ-binder-files-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out, err := exec.Command("go", "build", "-o", filepath.Join(dir, "writ-binder-files"),
		"github.com/pbleisch/writ/cmd/writ-binder-files").CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "building writ-binder-files: %v\n%s", err, out)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	filesBin = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// withFilesBinder puts writ-binder-files on PATH, as a reader installs it.
func withFilesBinder(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", filesBin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// fakeBinder installs a shell script as writ-binder-<name>, ahead of
// everything else on PATH.
func (l *lab) fakeBinder(name, script string) {
	l.t.Helper()
	bin := filepath.Join(l.root, "bin")
	p := filepath.Join(bin, "writ-binder-"+name)
	l.write(p, "#!/bin/sh\n"+script)
	if err := os.Chmod(p, 0o755); err != nil {
		l.t.Fatal(err)
	}
	if !strings.HasPrefix(os.Getenv("PATH"), bin+string(os.PathListSeparator)) {
		l.t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
}

const (
	planPath = "docs/deliverable/lab-feeder-step-one.md"
	plan     = "file:" + planPath
)

func fileHash(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// The worked example: pin writ-binder-files, approve a plan file byte for
// byte, and any edit to it, even prose the corpus binder ignores, reads as
// edited since approval until it is reverted.
func TestTheFilesBinderEndToEnd(t *testing.T) {
	withFilesBinder(t)
	l := newLabWith(t, "--binder", "files@1")
	want := fileHash(t, filepath.Join(l.author, filepath.FromSlash(planPath)))

	if out := l.approve(plan, words).out; !strings.Contains(out, "approved "+plan) || !strings.Contains(out, want) {
		t.Fatalf("approve did not record the file's sha256:\n%s", out)
	}
	reader := l.reader("ci")
	r := l.expect(cli.ExitOK, reader, "status", "--signers", l.signers)
	if !strings.Contains(r.out, "binder files@1 at") || !strings.Contains(r.out, "approved     "+plan) {
		t.Errorf("status does not show the approval under files@1:\n%s", r.out)
	}
	if got := strings.TrimSpace(l.mustWrit(reader, "hash", plan).out); got != want {
		t.Errorf("writ hash = %s, want %s", got, want)
	}

	edited := l.edit(planPath, "The worker's own, and it binds nothing.", "Rewritten freely.")
	l.git(reader, "pull", "-q")
	r = l.expect(cli.ExitRevised, reader, "status", "--signers", l.signers)
	if !strings.Contains(r.out, "edited since approval  "+plan) {
		t.Errorf("status does not say the plan was edited:\n%s", r.out)
	}
	r = l.expect(cli.ExitNotGranted, reader, "check", plan, "--at", edited, "--signers", l.signers)
	if !strings.HasPrefix(r.out, "not approved: "+plan+" is edited since approval") {
		t.Errorf("check does not say why: %q", r.out)
	}

	reverted := l.edit(planPath, "Rewritten freely.", "The worker's own, and it binds nothing.")
	l.git(reader, "pull", "-q")
	l.expect(cli.ExitOK, reader, "check", plan, "--at", reverted, "--signers", l.signers)
	// A bare slug is writ's own lookup over the binder's list.
	l.expect(cli.ExitOK, reader, "check", planPath, "--at", reverted, "--signers", l.signers)

	r = l.mustWrit(reader, "why", plan)
	if !strings.Contains(r.out, "approved "+want[:19]+" by files@1") {
		t.Errorf("why does not name the verb and the binder:\n%s", r.out)
	}
	r = l.mustWrit(reader, "verify", "--signers", l.signers)
	if !strings.Contains(r.out, "binder files@1 pinned") {
		t.Errorf("verify does not name the pin:\n%s", r.out)
	}

	r = l.expect(cli.ExitOK, reader, "binder", "test", "--vectors", filepath.Join("..", "..", "cmd", "writ-binder-files", "testdata", "vectors"))
	if !strings.Contains(r.out, "binder files@1 passes all") || !strings.Contains(r.out, "ok    vector line-endings") {
		t.Errorf("writ-binder-files does not pass its own conformance test:\n%s", r.out)
	}
}

// Readers refuse rather than fall back: a pinned binder that is not on PATH,
// or that answers to another name or version, is no result, never a pass.
func TestReadersRunOnlyThePinnedBinder(t *testing.T) {
	base := os.Getenv("PATH")
	withFilesBinder(t)
	l := newLabWith(t, "--binder", "files@1")
	l.approve(plan, words)
	reader := l.reader("gate")
	head := l.git(reader, "rev-parse", "HEAD")
	l.expect(cli.ExitOK, reader, "check", plan, "--at", head, "--signers", l.signers)

	t.Setenv("PATH", base)
	r := l.expect(cli.ExitError, reader, "check", plan, "--at", head, "--signers", l.signers)
	if !strings.Contains(r.stderr, "no writ-binder-files is on PATH") {
		t.Errorf("check does not say the binder is missing: %s", r)
	}
	l.expect(cli.ExitError, reader, "status", "--signers", l.signers)

	l.fakeBinder("files", `echo '{"binder":"files","version":2}'`+"\n")
	r = l.expect(cli.ExitError, reader, "status", "--signers", l.signers)
	if !strings.Contains(r.stderr, "describes itself as files@2") {
		t.Errorf("status does not refuse a binder of another version: %s", r)
	}
	// --root is the corpus binder's option.
	l.expect(cli.ExitError, reader, "status", "--root", "docs")
}

// writ init pins only a binder it can open itself.
func TestInitPinsOnlyABinderItCanOpen(t *testing.T) {
	l := newLab(t)
	for flag, want := range map[string]string{
		"nothing@1": "no writ-binder-nothing is on PATH",
		"corpus@2":  "describes itself as corpus@1",
	} {
		r := l.expect(cli.ExitRefused, l.root, "init", "--corpus", l.url, "--dir", filepath.Join(l.root, "w-"+flag),
			"--key", l.key, "--as", "trusted-agent", "--by", "Alex", "--binder", flag)
		if !strings.Contains(r.stderr, want) {
			t.Errorf("--binder %s: %s", flag, r)
		}
	}
	l.expect(cli.ExitError, l.root, "init", "--corpus", l.url, "--dir", filepath.Join(l.root, "w-bad"),
		"--key", l.key, "--as", "trusted-agent", "--by", "Alex", "--binder", "corpus")
}

// A new pin never passes or voids a grant silently: a grant counts only
// against a hash from the binder that made it, so after an upgrade every
// grant reads as edited since its grant, even when the bytes hash the same.
func TestRepinningShowsGrantsAsRevised(t *testing.T) {
	withFilesBinder(t)
	l := newLabWith(t, "--binder", "files@1")
	l.approve(plan, words)

	// files@2: the same hashes, under a new version of the rules.
	l.fakeBinder("files", `[ "$1" = describe ] && { echo '{"binder":"files","version":2}'; exit 0; }
exec '`+filepath.Join(filesBin, "writ-binder-files")+`' "$@"
`)
	r := l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", l.writer, "--key", l.key,
		"--as", "trusted-agent", "--by", "Alex", "--signers", l.signers, "--binder", "files@2")
	if !strings.Contains(r.out, "pinned binder files@2") {
		t.Errorf("init does not say it re-pinned:\n%s", r.out)
	}

	reader := l.reader("r")
	r = l.expect(cli.ExitRevised, reader, "status", "--signers", l.signers)
	if !strings.Contains(r.out, "edited since approval") || !strings.Contains(r.out, "by files@1, now") || !strings.Contains(r.out, "by files@2") {
		t.Errorf("status does not show the grant as made under the old binder:\n%s", r.out)
	}
	l.expect(cli.ExitOK, reader, "verify", "--signers", l.signers)

	l.approve(plan, "approve it under files@2")
	l.git(reader, "fetch", "-q")
	l.expect(cli.ExitOK, reader, "status", "--signers", l.signers)
	if n := len(strings.Fields(l.git(reader, "ls-tree", "-r", "--name-only", "origin/writ", "pins"))); n != 2 {
		t.Errorf("the ledger holds %d pins, want 2", n)
	}
}

// A ledger with no pin reads as corpus@1, and its grants keep their
// standing.
func TestALedgerWithoutAPinReadsAsCorpus1(t *testing.T) {
	l := newLab(t)
	head := l.git(l.author, "rev-parse", "HEAD")
	hash := strings.TrimSpace(l.mustWrit(l.author, "hash", deliverable).out)
	self := act.Ledger{V: act.LedgerVersion, ID: act.NewLedgerID(), At: "2026-12-06T00:35:00Z", RecordedBy: "trusted-agent"}
	grant := act.Act{V: act.Version, Ledger: self.ID, Kind: act.Grant, Verb: act.Approve, Entry: deliverable, Hash: hash, Binder: "corpus@1",
		AtCommit: head, At: "2026-12-06T00:35:52Z", By: "Alex", RecordedBy: "trusted-agent", Words: words, Source: "chat:unpinned"}
	rec := act.Record{Act: grant, Sig: l.sign(l.key, grant.Canonical())}

	worker := l.reader("unpinned")
	l.git(worker, "checkout", "-q", "--orphan", "unpinned")
	l.git(worker, "rm", "-rqf", ".")
	l.write(filepath.Join(worker, "README.md"), "a ledger with no pin\n")
	l.write(filepath.Join(worker, act.LedgerPath), string(act.LedgerRecord{Ledger: self, Sig: l.sign(l.key, self.Canonical())}.File()))
	l.write(filepath.Join(worker, filepath.FromSlash(grant.Path())), string(rec.File()))
	l.git(worker, "add", "-A")
	l.git(worker, "commit", "-q", "-m", "a ledger with no pin")
	l.git(worker, "push", "-q", "--force", "origin", "unpinned:writ")

	reader := l.reader("r")
	r := l.expect(cli.ExitOK, reader, "status", "--signers", l.signers)
	if !strings.Contains(r.out, "binder corpus@1") || !strings.Contains(r.out, "approved     "+deliverable) {
		t.Errorf("a grant on a ledger with no pin does not read as granted under corpus@1:\n%s", r.out)
	}
	r = l.expect(cli.ExitOK, reader, "check", deliverable, "--at", head, "--signers", l.signers)
	if !strings.HasPrefix(r.out, "approved: "+deliverable) {
		t.Errorf("check: %q", r.out)
	}
	r = l.expect(cli.ExitOK, reader, "verify", "--signers", l.signers)
	if !strings.Contains(r.out, "no pin; a ledger without one reads as corpus@1") {
		t.Errorf("verify does not say the ledger has no pin:\n%s", r.out)
	}
}

// The built-in binder answers the protocol an external binder speaks, so it
// is the reference implementation and another binder can wrap it.
func TestTheCorpusBinderSpeaksTheProtocol(t *testing.T) {
	l := newLab(t)
	reader := l.reader("r")
	gitDir := filepath.Join(reader, ".git")
	head := l.git(reader, "rev-parse", "HEAD")

	r := l.mustWrit(reader, "binder", "corpus", "describe")
	if r.out != `{"binder":"corpus","version":1}`+"\n" {
		t.Errorf("describe printed %q", r.out)
	}
	r = l.mustWrit(reader, "binder", "corpus", "list", gitDir, head)
	const kept = `{"id":"deliverable:lab-feeder-step-one","path":"docs/deliverable/lab-feeder-step-one.md","hash":"sha256:857008ce09fe04fb60aa37056f0f4b369fcf443543191d40b1fa7a9c03d9ce01"}`
	if !strings.Contains(r.out, kept+"\n") || !strings.Contains(r.out, `{"id":"thread:feeder-demoable","path":"docs/thread/feeder-demoable.md","unbindable":`) {
		t.Errorf("list does not print kept's hash and the unbindable thread:\n%s", r.out)
	}
	r = l.mustWrit(reader, "binder", "corpus", "bind", gitDir, head, deliverable)
	if r.out != kept+"\n" {
		t.Errorf("bind printed %q", r.out)
	}
	l.expect(3, reader, "binder", "corpus", "bind", gitDir, head, "deliverable:no-such-thing")
	l.expect(cli.ExitError, reader, "binder", "corpus", "list", gitDir)

	r = l.expect(cli.ExitOK, reader, "binder", "test")
	if !strings.Contains(r.out, "binder corpus@1 passes all 6 checks") {
		t.Errorf("corpus@1 does not pass its conformance test:\n%s", r.out)
	}
}

// The conformance test catches a binder that answers differently each time,
// or that reads a working tree instead of the commit.
func TestBinderTestCatchesWhatTheContractForbids(t *testing.T) {
	l := newLab(t)
	state := filepath.Join(l.root, "counter")
	l.fakeBinder("clock", `case "$1" in
describe) echo '{"binder":"clock","version":1}' ;;
list) n=$(cat '`+state+`' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '`+state+`'
  printf '{"id":"x:y","path":"p","hash":"sha256:%064d"}\n' "$n" ;;
*) exit 3 ;;
esac
`)
	l.fakeBinder("peek", `case "$1" in
describe) echo '{"binder":"peek","version":1}' ;;
list|bind) [ "$1" = bind ] && [ "$4" != x:y ] && exit 3
  n=$(ls -A | wc -l | tr -d ' ')
  printf '{"id":"x:y","path":"p","hash":"sha256:%064d"}\n' "$n" ;;
esac
`)
	l.fakeBinder("sloppy", `case "$1" in
describe) echo '{"binder":"sloppy","version":1}' ;;
*) echo '{"id":"x:a b","path":"a b","hash":"sha256:'$(printf '%064d' 0)'"}' ;;
esac
`)

	r := l.expect(cli.ExitInvalid, l.author, "binder", "test", "--binder", "clock@1")
	if !strings.Contains(r.out, "FAIL  list is deterministic") {
		t.Errorf("a binder that answers differently each time passes:\n%s", r.out)
	}
	r = l.expect(cli.ExitInvalid, l.author, "binder", "test", "--binder", "peek@1")
	if !strings.Contains(r.out, "FAIL  the working tree has no effect") || !strings.Contains(r.out, "ok    list is deterministic") {
		t.Errorf("a binder that reads the working tree passes:\n%s", r.out)
	}
	r = l.expect(cli.ExitInvalid, l.author, "binder", "test", "--binder", "sloppy@1")
	if !strings.Contains(r.out, "FAIL  list follows the protocol") || !strings.Contains(r.out, "whitespace") {
		t.Errorf("a binder whose ids writ cannot use passes:\n%s", r.out)
	}

	// Readers refuse the same output rather than use it.
	w := filepath.Join(l.root, "sloppy-writer")
	l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", w, "--key", l.key, "--as", "trusted-agent", "--by", "Alex", "--binder", "sloppy@1")
	r = l.expect(cli.ExitError, w, "status")
	if !strings.Contains(r.stderr, "binder sloppy@1 broke its contract") {
		t.Errorf("status used output that breaks the contract: %s", r)
	}
}
