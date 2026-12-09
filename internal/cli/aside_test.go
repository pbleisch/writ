package cli_test

// These are the ledger recovery design's end-to-end checks for set-asides and
// the recovery key (docs/design.md, "Setting aside"): a forged act set aside
// with the recovery key brings check back to exit 0 with every approval kept;
// the owner's key cannot sign a recovery record; a set-aside naming other
// bytes than the file holds is a problem; and writ v0.1.0 gives exit 4, never
// 0, on a 0.2 ledger.

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
	"github.com/pbleisch/writ/internal/sig"
)

const (
	recoverer   = "ledger-recovery"
	recoverWord = "this act was forged with the worker's key; Alex never ratified 0003"
	incident    = "incident:2026-12-08-forged-act"
)

// withRecoveryKey makes the recovery key and lists it on the signer list the
// writer and the gate share, for the recovery namespace by name.
func (l *lab) withRecoveryKey() string {
	l.t.Helper()
	k := l.keygenAlg("recovery", sig.SLHDSASHA2128s)
	data, err := os.ReadFile(l.signers)
	if err != nil {
		l.t.Fatal(err)
	}
	l.write(l.signers, string(data)+recoverer+` namespaces="`+act.RecoverNamespace+`" `+l.pub(k)+"\n")
	return k
}

// recover runs writ recover set-aside in the writer clone with key.
func (l *lab) recover(want int, target, key string) result {
	l.t.Helper()
	return l.expect(want, l.writer, "recover", "set-aside", target, "--key", key, "--by", "Alex",
		"--words", recoverWord, "--source", incident)
}

// forgeAct pushes the demo's beat 7: a ratification of 0003 recorded as
// trusted-agent and signed with the worker's own key.
func (l *lab) forgeAct(commit string) act.Act {
	l.t.Helper()
	forged := l.ratification(workDecision, commit, "2026-12-06T09:00:00Z", "trusted-agent")
	l.pushAct(l.reader("worker-forges"), forged, l.worker, act.Sig{})
	return forged
}

// pushFile commits a file of any bytes to the forge's ledger from a fresh
// clone, as a tool bug or a worker with a forge credential could.
func (l *lab) pushFile(name, path string, data []byte) {
	l.t.Helper()
	clone := l.reader(name)
	l.git(clone, "checkout", "-q", "writ")
	l.write(filepath.Join(clone, filepath.FromSlash(path)), string(data))
	l.git(clone, "add", "-A")
	l.git(clone, "commit", "-q", "-m", "a file writ did not write")
	l.git(clone, "push", "-q", "origin", "writ")
}

// pushAside signs a set-aside with key under its authority's namespace and
// pushes it as pushFile does.
func (l *lab) pushAside(name string, a act.Aside, key string) act.AsideRecord {
	l.t.Helper()
	rec := act.AsideRecord{Aside: a, Sig: l.signUnder(key, a.Namespace(), a.Canonical())}
	l.pushFile(name, a.Path(), rec.File())
	return rec
}

// fileOf reads a file of the forge's ledger tip.
func (l *lab) fileOf(path string) []byte {
	l.t.Helper()
	cmd := exec.Command("git", "--git-dir", l.forge, "cat-file", "blob", "refs/heads/writ:"+path)
	out, err := cmd.Output()
	if err != nil {
		l.t.Fatalf("git cat-file %s: %v", path, err)
	}
	return out
}

func mustContain(t *testing.T, what, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("%s does not say %q:\n%s", what, w, got)
		}
	}
}

// A forged act stops the gate for every entry and stops the owner's writer.
// The recovery key sets it aside through the writer clone, with the person's
// words and an incident reference: the gate answers again from exactly the
// acts it counted before, every approval kept, and the forged act stays on the
// branch, listed with the record that set it aside.
func TestARecoverySetAsideOfAForgedActKeepsEveryApproval(t *testing.T) {
	l := newLab(t)
	rescue := l.withRecoveryKey()
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	l.mustWrit(l.writer, "ratify", notesDecision, "--words", "ratified: notes live in a corpus", "--source", "chat:notes")
	forged := l.forgeAct(commit)

	gate := l.reader("gate")
	for _, e := range []string{deliverable, notesDecision} {
		l.expect(cli.ExitInvalid, gate, "check", e, "--at", commit, "--signers", l.signers)
	}
	r := l.expect(cli.ExitInvalid, l.writer, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
	mustContain(t, "the writer's refusal", r.stderr, "fails verification")

	r = l.recover(cli.ExitOK, forged.Path(), rescue)
	mustContain(t, "recover", r.out, "set aside "+forged.Path(), "a ratification of "+workDecision+" by Alex, recorded by trusted-agent",
		"it was a problem", "is not on the signer list", "published to origin/writ")
	if r.stderr != "" {
		t.Errorf("recover warns: %s", r.stderr)
	}

	l.git(gate, "fetch", "-q")
	for _, e := range []string{deliverable, notesDecision} {
		l.expect(cli.ExitOK, gate, "check", e, "--at", commit, "--signers", l.signers)
	}
	r = l.expect(cli.ExitNotGranted, gate, "check", workDecision, "--at", commit, "--signers", l.signers)
	mustContain(t, "check on the forged entry", r.out, "not granted", "1 file set aside", forged.Path(),
		"set aside by recovery", "recorded by "+recoverer, recoverWord, incident)

	r = l.expect(cli.ExitOK, gate, "status", "--signers", l.signers)
	mustContain(t, "status", r.out, "2 acts, 1 file set aside", "approved     "+deliverable, "ratified     "+notesDecision, forged.Path())
	r = l.expect(cli.ExitOK, gate, "status", "--signers", l.signers, "--json")
	mustContain(t, "status --json", r.out, `"set_aside": [`, `"path": "`+forged.Path(), `"authority": "recovery"`, `"asides": 1`)
	r = l.expect(cli.ExitOK, gate, "verify", "--signers", l.signers)
	mustContain(t, "verify", r.out, "verified 2 acts and 1 set-aside (1 file set aside)", forged.Path())
	r = l.expect(cli.ExitOK, gate, "why", workDecision, "--signers", l.signers)
	mustContain(t, "why", r.out, "not granted", forged.Path()[10:22]+", set aside", "words: \"ratify it\"", recoverWord)

	// The forged act's words are in no capture, and are not checked; the
	// set-aside's own words are.
	captures := filepath.Join(l.root, "captures")
	l.write(filepath.Join(captures, "chat", "deliverable-lab-feeder-step-one"), "Alex: "+words+"\n")
	l.write(filepath.Join(captures, "chat", "notes"), "Alex: ratified: notes live in a corpus\n")
	l.write(filepath.Join(captures, "incident", "2026-12-08-forged-act"), "Alex: "+recoverWord+"\n")
	l.expect(cli.ExitOK, gate, "verify", "--signers", l.signers, "--sources", captures)
	l.write(filepath.Join(captures, "incident", "2026-12-08-forged-act"), "Alex: nothing to see\n")
	r = l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers, "--sources", captures)
	mustContain(t, "verify --sources", r.out, "asides/", "its words do not appear in source "+incident)

	// The writer records again, and setting the file aside twice records
	// nothing.
	l.mustWrit(l.writer, "ratify", workDecision, "--words", "ratify 0003", "--source", "chat:0003")
	r = l.recover(cli.ExitOK, forged.Path(), rescue)
	mustContain(t, "a second recover", r.out, "already set aside", "nothing recorded")
	l.git(gate, "fetch", "-q")
	l.expect(cli.ExitOK, gate, "check", workDecision, "--at", commit, "--signers", l.signers)
}

// The owner's key cannot sign a recovery record: the writer will not use it,
// and one pushed past the writer is a problem, because a line with no
// namespaces= option does not name the recovery namespace. Listing the
// owner's key with both namespaces by name is the deployment setting that
// lets it recover, deliberately.
func TestTheOwnersKeyCannotSignARecoveryRecord(t *testing.T) {
	l := newLab(t)
	l.withRecoveryKey()
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	forged := l.forgeAct(commit)

	r := l.recover(cli.ExitRefused, forged.Path(), l.key)
	mustContain(t, "recover with the owner's key", r.stderr, "is not a recovery key", `namespaces="writ-recover@v1"`)

	data := l.fileOf(forged.Path())
	for i, as := range []string{"trusted-agent", recoverer} {
		a := act.Aside{V: act.AsideVersion, Ledger: l.ledgerID(), Authority: act.Recovery, Target: forged.Path(), TargetSHA256: act.FileSHA256(data),
			At: "2026-12-08T09:00:0" + string(rune('0'+i)) + "Z", By: "Alex", RecordedBy: as, Words: recoverWord, Source: incident}
		rec := l.pushAside("owner-recovers-"+as, a, l.key)
		gate := l.reader("gate-" + as)
		r = l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers)
		mustContain(t, "verify of a recovery record signed by the owner's key", r.out, rec.Aside.Path(), forged.Path())
		l.expect(cli.ExitInvalid, gate, "check", deliverable, "--at", commit, "--signers", l.signers)
	}
	r = l.expect(cli.ExitInvalid, l.reader("gate"), "verify", "--signers", l.signers)
	mustContain(t, "verify", r.out, "is listed for trusted-agent but not for namespace writ-recover@v1 by name",
		"is on the signer list but not for "+recoverer)

	t.Run("listed for both namespaces by name", func(t *testing.T) {
		l := newLab(t)
		l.write(l.signers, `trusted-agent namespaces="writ-act@v1,writ-recover@v1" `+l.pub(l.key)+"\n")
		commit := l.git(l.author, "rev-parse", "HEAD")
		l.approve(deliverable, words)
		forged := l.forgeAct(commit)
		r := l.recover(cli.ExitOK, forged.Path(), l.key)
		mustContain(t, "recover", r.out, "set aside "+forged.Path())
		l.expect(cli.ExitOK, l.reader("gate"), "check", deliverable, "--at", commit, "--signers", l.signers)
	})
}

// A set-aside names its target by path and the SHA-256 of its bytes. One
// naming other bytes than the file holds is a problem, and sets nothing
// aside. A recovery set-aside is appended onto a ledger with problems only
// when it clears at least one and adds none, one problem at a time.
func TestASetAsideNamingOtherBytesIsAProblem(t *testing.T) {
	l := newLab(t)
	rescue := l.withRecoveryKey()
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	forged := l.forgeAct(commit)

	a := act.Aside{V: act.AsideVersion, Ledger: l.ledgerID(), Authority: act.Recovery, Target: forged.Path(), TargetSHA256: act.FileSHA256([]byte("other bytes")),
		At: "2026-12-08T09:00:00Z", By: "Alex", RecordedBy: recoverer, Words: recoverWord, Source: incident}
	wrong := l.pushAside("wrong-bytes", a, rescue)
	gate := l.reader("gate")
	r := l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers)
	mustContain(t, "verify", r.out, wrong.Aside.Path()+": its target "+forged.Path()+" holds other bytes than it names", forged.Path()+": key ")
	l.expect(cli.ExitInvalid, gate, "check", deliverable, "--at", commit, "--signers", l.signers)

	// A set-aside that clears no problem is not recorded onto this ledger,
	// and nor is one of a file the ledger does not hold.
	grant := l.pathOf(l.lastRecord())
	r = l.recover(cli.ExitInvalid, grant, rescue)
	mustContain(t, "recover of a counted grant", r.stderr, "clears none of its problems")
	l.recover(cli.ExitRefused, "acts/2026/"+strings.Repeat("0", 64)+".json", rescue)

	r = l.recover(cli.ExitOK, forged.Path(), rescue)
	mustContain(t, "recover of the forged act", r.stderr, "still fails verification: 1 problem remains", wrong.Aside.Path())
	r = l.recover(cli.ExitOK, wrong.Aside.Path(), rescue)
	mustContain(t, "recover of the bad set-aside", r.out, "a set-aside of "+forged.Path(), "it was a problem: its target")
	l.git(gate, "fetch", "-q")
	l.expect(cli.ExitOK, gate, "verify", "--signers", l.signers)
	l.expect(cli.ExitOK, gate, "check", deliverable, "--at", commit, "--signers", l.signers)

	// Neither a counted pin nor a counted set-aside is ever set aside.
	pin := l.git(l.writer, "ls-tree", "-r", "--name-only", "writ", "pins")
	mustContain(t, "recover of the pin", l.recover(cli.ExitRefused, pin, rescue).stderr, "counted pin")
	counted := strings.Fields(l.git(l.writer, "ls-tree", "-r", "--name-only", "writ", "asides"))
	for _, p := range counted {
		if p != wrong.Aside.Path() {
			mustContain(t, "recover of a counted set-aside", l.recover(cli.ExitRefused, p, rescue).stderr, "never undone")
		}
	}
}

// The owner's writer sets aside one of its own grants: the approval of an
// edit recorded by mistake ends, and the approval of the original text
// stands, which a release would have ended too. Anything else is the
// recovery key's.
func TestASetAsideOfOnesOwnGrantKeepsTheOthers(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)
	original := l.git(l.author, "rev-parse", "HEAD")
	edited := l.edit("docs/deliverable/lab-feeder-step-one.md", "on real data.", "on sample data.")
	l.approve(deliverable, "approve the edit")
	id := l.lastRecord()

	captures := filepath.Join(l.root, "captures")
	l.write(filepath.Join(captures, "chat", "deliverable-lab-feeder-step-one"), "Alex: "+words+"\n")
	l.write(filepath.Join(captures, "chat", "2026-12-07-d"), "Alex: the edit to step 1 was never approved\n")
	r := l.expect(cli.ExitInvalid, l.writer, "verify", "--signers", l.signers, "--sources", captures)
	mustContain(t, "verify --sources before", r.out, "its words do not appear")

	r = l.mustWrit(l.writer, "set-aside", id, "--words", "the edit to step 1 was never approved", "--source", "chat:2026-12-07-d")
	mustContain(t, "set-aside", r.out, "set aside acts/", "an approval of "+deliverable+" by Alex, recorded by trusted-agent", "1 other act on "+deliverable+" still counts")

	gate := l.reader("gate")
	r = l.expect(cli.ExitNotGranted, gate, "check", deliverable, "--at", edited, "--signers", l.signers)
	mustContain(t, "check at the edit", r.out, "edited since approval", "set aside by own", "the edit to step 1 was never approved")
	l.expect(cli.ExitOK, gate, "check", deliverable, "--at", original, "--signers", l.signers)
	reverted := l.edit("docs/deliverable/lab-feeder-step-one.md", "on sample data.", "on real data.")
	l.git(gate, "fetch", "-q")
	l.expect(cli.ExitOK, gate, "check", deliverable, "--at", reverted, "--signers", l.signers)
	l.expect(cli.ExitOK, l.writer, "verify", "--signers", l.signers, "--sources", captures)
	r = l.expect(cli.ExitOK, gate, "why", deliverable, "--signers", l.signers)
	mustContain(t, "why", r.out, ", set aside\n", "set aside by own", "approve the edit", "the edit to step 1 was never approved")

	r = l.mustWrit(l.writer, "set-aside", id, "--words", "again", "--source", "chat:again")
	mustContain(t, "a second set-aside", r.out, "already set aside", "nothing recorded")
	pin := l.git(l.writer, "ls-tree", "-r", "--name-only", "writ", "pins")
	r = l.expect(cli.ExitRefused, l.writer, "set-aside", pin, "--words", "drop the pin", "--source", "chat:pin")
	mustContain(t, "a set-aside of the pin", r.stderr, "not an act this writer counts", "recovery key")

	l.mustWrit(l.writer, "release", deliverable, "--words", "drop step 1", "--source", "chat:drop")
	r = l.expect(cli.ExitRefused, l.writer, "set-aside", l.lastRecord(), "--words", "undo the release", "--source", "chat:undo")
	mustContain(t, "a set-aside of a release", r.stderr, "it is a release", "writ recover set-aside")
}

// Each signer sets aside only its own grants. A tool's writer sets aside its
// own with its result and report. A gate whose signer list does not hold the
// recovery key does not honour a recovery set-aside: under its rules the
// record is left out, and the problem it targets still stops the gate.
func TestEachSignerSetsAsideOnlyItsOwn(t *testing.T) {
	l := newVoucherLab(t)
	rescue := l.withRecoveryKey()
	l.ratifyScan()
	l.approve(deliverable, words)
	scanAct := strings.Fields(l.git(l.writer, "log", "-1", "--format=%b", "refs/heads/writ~1"))[1] // act <id>

	r := l.expect(cli.ExitRefused, l.writer, "set-aside", scanAct, "--words", "not mine", "--source", "chat:x")
	mustContain(t, "the owner's set-aside of the scanner's grant", r.stderr, "another signer's act")
	r = l.expect(cli.ExitError, l.scanner, "set-aside", scanAct, "--words", "words", "--source", "ci:x")
	mustContain(t, "a tool's set-aside with words", r.stderr, "--words are a person's")
	l.mustWrit(l.scanner, "set-aside", scanAct, "--result", "scanned the wrong commit", "--report", l.report, "--source", "ci:scans/wrong.json")

	gate := l.reader("gate")
	l.expect(cli.ExitNotGranted, gate, l.gate(l.scan, "--at", l.scanned)...)
	l.expect(cli.ExitOK, gate, l.gate(deliverable, "--at", l.scanned)...)
	r = l.expect(cli.ExitOK, gate, "why", l.scan, "--signers", l.signers, "--rules", l.rules)
	mustContain(t, "why", r.out, "set aside by own", "tool "+scanTool, "scanned the wrong commit")

	forged := l.forgeAct(l.scanned)
	l.recover(cli.ExitOK, forged.Path(), rescue)
	l.git(gate, "fetch", "-q")
	l.expect(cli.ExitOK, gate, l.gate(deliverable, "--at", l.scanned)...)

	// A gate that lists no recovery key.
	plain := filepath.Join(l.root, "gate-without-recovery", "signers")
	l.write(plain, "trusted-agent "+l.pub(l.key)+"\nscanner "+l.pub(l.scanKey)+"\n")
	r = l.expect(cli.ExitInvalid, gate, "check", deliverable, "--at", l.scanned, "--signers", plain, "--rules", l.rules)
	mustContain(t, "a gate without the recovery key", r.out, forged.Path())
	r = l.expect(cli.ExitInvalid, gate, "status", "--signers", plain, "--rules", l.rules)
	mustContain(t, "status without the recovery key", r.out, "left out by the signer list or rules", "asides/", "! "+forged.Path())
}

// A broken file set aside changes no standing; one that was a mangled
// release leaves in force the grants it would have ended, so recover says
// what the file appears to be. A stray file the ledger cannot read is set
// aside the same way.
func TestRecoverSaysWhatAMangledFileAppearsToBe(t *testing.T) {
	l := newLab(t)
	rescue := l.withRecoveryKey()
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	l.mustWrit(l.writer, "release", deliverable, "--words", "drop step 1", "--source", "chat:drop")
	path := l.pathOf(l.lastRecord())
	mangled := "acts/2026/" + strings.Repeat("ab", 32) + ".json"
	l.pushFile("tool-bug", mangled, bytes.ReplaceAll(l.fileOf(path), []byte("    "), []byte("  ")))
	l.pushFile("stray", "notes.txt", []byte("a note\n"))

	gate := l.reader("gate")
	l.expect(cli.ExitInvalid, gate, "check", deliverable, "--at", commit, "--signers", l.signers)
	r := l.recover(cli.ExitOK, mangled, rescue)
	mustContain(t, "recover of the mangled release", r.out, "not a record writ wrote; it reads as a release of "+deliverable+" by Alex")
	mustContain(t, "recover's warning", r.stderr, "reads as a release", "record it again", "1 problem remains")
	l.recover(cli.ExitOK, "notes.txt", rescue)

	l.git(gate, "fetch", "-q")
	r = l.expect(cli.ExitNotGranted, gate, "check", deliverable, "--at", commit, "--signers", l.signers)
	mustContain(t, "check", r.out, "was released", mangled)
	l.expect(cli.ExitOK, gate, "verify", "--signers", l.signers)
}

// A far-future act stops the writer by name; set aside, it dates nothing and
// the writer stamps from its own clock again.
func TestASetAsideFarFutureActNoLongerDatesTheLedger(t *testing.T) {
	l := newLab(t)
	rescue := l.withRecoveryKey()
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	future := l.ratification(notesDecision, commit, endOfFormat, "trusted-agent")
	l.pushAct(l.reader("planter"), future, l.key, act.Sig{})
	l.expect(cli.ExitRefused, l.writer, "ratify", workDecision, "--words", "ratify 0003", "--source", "chat:w")

	r := l.recover(cli.ExitOK, future.Path(), rescue)
	mustContain(t, "recover of a counted act", r.out, "it was counted")
	l.mustWrit(l.writer, "ratify", workDecision, "--words", "ratify 0003", "--source", "chat:w")
	year := strconv.Itoa(time.Now().UTC().Year())
	if p := l.pathOf(l.lastRecord()); !strings.HasPrefix(p, "acts/"+year+"/") {
		t.Errorf("the new act %s is not dated by the writer's clock", p)
	}
}

// lastRecord is the id of the record the writer committed last.
func (l *lab) lastRecord() string {
	l.t.Helper()
	return strings.Fields(l.git(l.writer, "log", "-1", "--format=%b", "refs/heads/writ"))[1]
}

// pathOf is the path of the record with id on the writer's ledger.
func (l *lab) pathOf(id string) string {
	l.t.Helper()
	for _, p := range strings.Fields(l.git(l.writer, "ls-tree", "-r", "--name-only", "writ")) {
		if strings.HasSuffix(p, "/"+id+".json") {
			return p
		}
	}
	l.t.Fatalf("no record %s on the writer's ledger", id)
	return ""
}

// writ v0.1.0 gives no result on a 0.2 ledger, never a wrong one: every
// record on it, act, pin and set-aside, is signed in writ's envelope, which
// v0.1.0 does not read (exit 4). It is given a signer list it can read, an
// OpenSSH line for the principal, so the ledger is what it refuses. A gate
// left on v0.1.0 after its ledger moves to 0.2 stops rather than counting.
func TestWritV010GivesNoResultOnA02Ledger(t *testing.T) {
	old := buildRelease(t, "v0.1.0")
	l := newLab(t)
	rescue := l.withRecoveryKey()
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	l.mustWrit(l.writer, "ratify", notesDecision, "--words", "ratified", "--source", "chat:notes")

	// v0.1.0's own signer-list format: an OpenSSH key line. The key is
	// well-formed and signs nothing here; v0.1.0 stops at the records.
	oldList := filepath.Join(l.root, "v0.1-signers")
	l.write(oldList, "trusted-agent "+openSSHEd25519Line()+"\n")
	readers := [][]string{
		{"check", notesDecision, "--at", commit, "--signers", oldList},
		{"status", "--signers", oldList},
		{"status"},
		{"verify", "--signers", oldList},
	}
	noResult := func(gate, why string) {
		t.Helper()
		for _, args := range readers {
			r := runRelease(t, old, gate, args...)
			if r.code != cli.ExitInvalid {
				t.Errorf("v0.1.0 writ %s: want exit 4, got %s", strings.Join(args, " "), r)
			}
			mustContain(t, "v0.1.0 writ "+strings.Join(args, " "), r.out+r.stderr, why)
		}
	}
	// The ledger record is a file v0.1.0 does not know, and acts and a pin
	// are each refused for their envelope.
	gate := l.reader("gate")
	l.expect(cli.ExitOK, gate, "check", notesDecision, "--at", commit, "--signers", l.signers)
	noResult(gate, "ledger.json: is not part of a writ ledger")
	mustContain(t, "v0.1.0 writ status", runRelease(t, old, gate, "status", "--signers", oldList).out, "sig is not a string")

	// Set-asides too, which v0.1.0 knew nothing of.
	grant := strings.Fields(l.git(l.writer, "log", "-1", "--format=%b", "refs/heads/writ~1"))[1] // act <id>
	l.mustWrit(l.writer, "set-aside", grant, "--words", "not yet", "--source", "chat:not-yet")
	forged := l.forgeAct(commit)
	l.recover(cli.ExitOK, forged.Path(), rescue)
	l.git(gate, "fetch", "-q")
	l.expect(cli.ExitOK, gate, "check", notesDecision, "--at", commit, "--signers", l.signers)
	l.expect(cli.ExitOK, gate, "verify", "--signers", l.signers)
	noResult(gate, "is not part of a writ ledger")
}

// runRelease runs the writ binary old, built by buildRelease, in dir.
func runRelease(t *testing.T, old, dir string, args ...string) result {
	t.Helper()
	cmd := exec.Command(old, append([]string{"-C", dir}, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return result{code: code, out: out.String(), stderr: errb.String()}
}

// openSSHEd25519Line is an OpenSSH public key line, "ssh-ed25519 <base64>",
// as writ 0.1's signer lists hold one. Its key is fixed and nobody's.
func openSSHEd25519Line() string {
	var blob []byte
	for _, field := range [][]byte{[]byte("ssh-ed25519"), bytes.Repeat([]byte{0x2a}, 32)} {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(field)))
		blob = append(blob, field...)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

// buildRelease builds the writ of a release tag from this repository's
// history, or skips when the history is not here (a shallow clone without
// tags).
func buildRelease(t *testing.T, tag string) string {
	t.Helper()
	needTools(t)
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not installed")
	}
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("git", "-C", repo, "rev-parse", "--verify", "--quiet", tag+"^{commit}").Run(); err != nil {
		t.Skipf("tag %s is not in this clone; fetch the full history to run this check", tag)
	}
	src := t.TempDir()
	archive := exec.Command("git", "-C", repo, "archive", "--format=tar", tag)
	tar := exec.Command("tar", "-x", "-C", src)
	pipe, err := archive.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	tar.Stdin = pipe
	if err := tar.Start(); err != nil {
		t.Fatal(err)
	}
	if err := archive.Run(); err != nil {
		t.Fatalf("git archive %s: %v", tag, err)
	}
	if err := tar.Wait(); err != nil {
		t.Fatalf("tar: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "writ-"+tag)
	build := exec.Command("go", "build", "-o", bin, "./cmd/writ")
	build.Dir = src
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", tag, err, out)
	}
	return bin
}

// A set-aside only adds a file, so it never trips a gate's file witness, and
// it never silences one: a witnessed act tampered in place still fails a gate
// with the witness once it is set aside.
func TestASetAsideNeverSilencesTheFileWitness(t *testing.T) {
	l := newLab(t)
	rescue := l.withRecoveryKey()
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	approval := l.pathOf(l.lastRecord())
	witness := l.gateState("witness")
	l.expect(cli.ExitOK, l.ci("seed"), "verify", "--signers", l.signers, "--seed-witness", witness)

	forged := l.forgeAct(commit)
	l.recover(cli.ExitOK, forged.Path(), rescue)
	l.expect(cli.ExitOK, l.ci("forged-set-aside"), "check", deliverable, "--at", "main", "--signers", l.signers, "--witness", witness)

	tampered := bytes.Replace(l.fileOf(approval), []byte("as written"), []byte("with any changes"), 1)
	l.pushFile("tamper", approval, tampered)
	// The writer's sync refuses the tampered commit; a clone that holds it
	// anyway, as one that took it before sync refused such commits does,
	// sets it aside.
	r := l.expect(cli.ExitInvalid, l.writer, "sync")
	mustContain(t, "sync", r.stderr, approval, "changes it")
	l.git(l.writer, "update-ref", "refs/heads/writ", "refs/remotes/origin/writ")
	r = l.recover(cli.ExitOK, approval, rescue)
	mustContain(t, "recover of the tampered act", r.out, "it was a problem")
	ci := l.ci("tampered-set-aside")
	l.expect(cli.ExitNotGranted, ci, "check", deliverable, "--at", "main", "--signers", l.signers)
	r = l.expect(cli.ExitInvalid, ci, "check", deliverable, "--at", "main", "--signers", l.signers, "--witness", witness)
	mustContain(t, "check with the witness", r.out, approval, "the file changed after this gate accepted it")
}
