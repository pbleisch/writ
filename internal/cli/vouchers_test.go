package cli_test

// These test several vouchers on one ledger (docs/design.md, "Several
// vouchers"): the owner approves a deliverable through trusted-agent, a security
// scanner ratifies a scan with its own key, and a merge gate requires both.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
	"github.com/pbleisch/writ/internal/ledger"
)

const (
	scanTool   = "trivy 0.58.1"
	scanResult = "clean: 0 findings at HIGH or above"
	mergeRules = `# the merge gate: the owner's agent signs everything but scans,
# and the scanner signs scans and nothing else
kind     deliverable   trusted-agent
kind     scan          scanner
default  trusted-agent
tool     scanner
`
)

// voucherLab is a lab whose merge gate counts two signers: trusted-agent, which
// records the owner's acts, and scanner, a tool.
type voucherLab struct {
	*lab
	scanKey string // the scanner's signing key
	scanner string // the scanner's writer clone
	rules   string // the merge gate's signer rules
	scan    string // the scan entry, scan:<the commit it scanned>
	scanned string // the corpus commit the scan entry was added at
	report  string // the scanner's full output
}

func newVoucherLab(t *testing.T) *voucherLab {
	t.Helper()
	l := &voucherLab{lab: newLab(t)}
	l.scanKey = l.keygen("scanner")
	l.write(l.signers, "trusted-agent "+l.pub(l.key)+"\nscanner "+l.pub(l.scanKey)+"\n")
	l.rules = filepath.Join(filepath.Dir(l.signers), "rules")
	l.write(l.rules, mergeRules)

	// The corpus gains a kind for scan results. The id and commit are quoted:
	// a short commit id can be all digits, which YAML reads as an integer.
	code := l.git(l.author, "rev-parse", "--short=7", "HEAD")
	l.scan = "scan:" + code
	l.write(filepath.Join(l.author, "docs", "_schema", "scan.yaml"),
		"type: scan\nlabel: Scan\nhash: [commit, findings]\n")
	l.write(filepath.Join(l.author, "docs", "scan", code+".md"),
		"---\nid: \""+code+"\"\ntype: scan\nfields:\n  commit: \""+code+"\"\n  findings: []\n---\n\nThe scanner's result for "+code+".\n")
	l.git(l.author, "add", "-A")
	l.git(l.author, "commit", "-q", "-m", "scan "+code)
	l.git(l.author, "push", "-q", "origin", "main")
	l.scanned = l.git(l.author, "rev-parse", "HEAD")

	// The owner's writer reads by the gate's rules from now on, and the
	// scanner gets a writer of its own.
	l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", l.writer, "--key", l.key,
		"--as", "trusted-agent", "--by", "Alex", "--signers", l.signers, "--rules", l.rules)
	l.scanner = filepath.Join(l.root, "ci", "ledger")
	r := l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", l.scanner, "--key", l.scanKey,
		"--as", "scanner", "--tool", scanTool, "--signers", l.signers, "--rules", l.rules)
	if !strings.Contains(r.out, "acts are by tool "+scanTool+", recorded and signed by scanner") {
		t.Fatalf("init does not say it made a tool's writer:\n%s", r.out)
	}
	l.report = filepath.Join(l.root, "ci", "scan.json")
	l.write(l.report, `{"results":[],"tool":"trivy"}`+"\n")
	return l
}

// ratifyScan records the scanner's ratification of the scan entry.
func (l *voucherLab) ratifyScan() result {
	l.t.Helper()
	return l.mustWrit(l.scanner, "ratify", l.scan, "--result", scanResult, "--report", l.report,
		"--source", "ci:scans/"+strings.TrimPrefix(l.scan, "scan:")+".json")
}

func (l *voucherLab) gate(args ...string) []string {
	return append(append([]string{"check"}, args...), "--signers", l.signers, "--rules", l.rules)
}

// The merge gate requires the owner's approval of the deliverable and the
// scanner's ratification of the scan at the commit. It passes only with both,
// and the first line says which requirement is missing.
func TestAGateRequiringTheOwnerAndTheScannerPassesOnlyWithBoth(t *testing.T) {
	l := newVoucherLab(t)
	gate := l.reader("merge-gate")
	check := l.gate(deliverable, l.scan, "--at", l.scanned)

	r := l.expect(cli.ExitNotGranted, gate, check...)
	if !strings.HasPrefix(r.out, "not met: 2 of 2 requirements") {
		t.Errorf("neither requirement is met, and the gate says:\n%s", r.out)
	}

	l.ratifyScan()
	l.git(gate, "fetch", "-q")
	r = l.expect(cli.ExitNotGranted, gate, check...)
	if !strings.HasPrefix(r.out, "not met: 1 of 2 requirements at "+l.scanned[:12]+" ("+deliverable+")") ||
		!strings.Contains(r.out, "  ratified: "+l.scan) || !strings.Contains(r.out, "  not granted: "+deliverable) {
		t.Errorf("the scan alone passes, or the gate does not say what is missing:\n%s", r.out)
	}

	l.approve(deliverable, words)
	l.git(gate, "fetch", "-q")
	r = l.expect(cli.ExitOK, gate, check...)
	if !strings.HasPrefix(r.out, "met: all 2 requirements at "+l.scanned[:12]) ||
		!strings.Contains(r.out, "tool "+scanTool+", recorded by scanner") ||
		!strings.Contains(r.out, "Alex, recorded by trusted-agent") {
		t.Errorf("both vouchers do not pass the gate:\n%s", r.out)
	}

	// --by names whose grant each entry needs, in the gate's own command.
	l.expect(cli.ExitOK, gate, l.gate(deliverable, "--by", "trusted-agent", l.scan, "--by", "scanner", "--at", l.scanned)...)
	r = l.expect(cli.ExitError, gate, l.gate(l.scan, "--by", "trusted-agent", "--at", l.scanned)...)
	if !strings.Contains(r.stderr, "do not let trusted-agent sign scan") {
		t.Errorf("--by a signer the rules shut out of the kind is not refused: %s", r)
	}
	l.expect(cli.ExitError, gate, l.gate("--by", "scanner", l.scan, "--at", l.scanned)...)

	// One entry and no --by: exactly the line check always printed.
	r = l.expect(cli.ExitOK, gate, l.gate(l.scan, "--at", l.scanned)...)
	if !strings.HasPrefix(r.out, "ratified: "+l.scan+" at "+l.scanned[:12]+" matches act ") || strings.Count(r.out, "\n") != 1 {
		t.Errorf("a one-entry check does not print its one line:\n%s", r.out)
	}
	l.expect(cli.ExitOK, gate, "verify", "--signers", l.signers, "--rules", l.rules)
}

// A scan result written by anyone but the scanner never counts: an act
// claiming to be the scanner's but signed with another key fails the ledger,
// and one a worker signs under its own name is left out.
func TestAForgedScannerActFails(t *testing.T) {
	l := newVoucherLab(t)
	l.approve(deliverable, words)
	hash := strings.TrimSpace(l.mustWrit(l.author, "hash", l.scan, "--at", l.scanned).out)
	forged := act.Act{V: act.Version, Ledger: l.ledgerID(), Kind: act.Grant, Verb: act.Ratify, Entry: l.scan, Hash: hash, Binder: "corpus@1",
		AtCommit: l.scanned, At: "2026-12-07T09:00:00Z", RecordedBy: "scanner",
		Tool: scanTool, Result: scanResult, Report: "sha256:" + strings.Repeat("0", 64), Source: "ci:nothing"}

	t.Run("claiming the scanner, signed by a worker", func(t *testing.T) {
		worker := l.reader("worker-forges-scanner")
		l.pushAct(worker, forged, l.worker, act.Sig{})
		gate := l.reader("gate-a")
		r := l.expect(cli.ExitInvalid, gate, l.gate(deliverable, l.scan, "--at", l.scanned)...)
		if !strings.HasPrefix(r.out, "no result: the ledger fails verification") || !strings.Contains(r.out, "not on the signer list") {
			t.Errorf("the forgery does not stop the gate:\n%s", r.out)
		}
		l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers, "--rules", l.rules)
		l.undoForge(worker)
	})

	t.Run("in the worker's own name", func(t *testing.T) {
		own := forged
		own.RecordedBy = "worker"
		worker := l.reader("worker-signs-as-itself")
		l.pushAct(worker, own, l.worker, act.Sig{})
		gate := l.reader("gate-b")
		r := l.expect(cli.ExitNotGranted, gate, l.gate(deliverable, l.scan, "--at", l.scanned)...)
		if !strings.Contains(r.out, "not granted: "+l.scan+": no act grants it") || !strings.Contains(r.out, "left out by the signer list or rules") ||
			!strings.Contains(r.out, "recorded by worker with key") {
			t.Errorf("the worker's act counts, or is not shown as left out:\n%s", r.out)
		}
		r = l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers, "--rules", l.rules)
		if !strings.Contains(r.out, "neither of which the signer list names") {
			t.Errorf("verify does not report the act nobody may make:\n%s", r.out)
		}
		l.undoForge(worker)
	})

	t.Run("by the owner's agent, which may not sign scans", func(t *testing.T) {
		mine := forged
		mine.RecordedBy = "trusted-agent"
		worker := l.reader("agent-forges-a-scan")
		l.pushAct(worker, mine, l.key, act.Sig{})
		gate := l.reader("gate-c")
		r := l.expect(cli.ExitNotGranted, gate, l.gate(l.scan, "--at", l.scanned)...)
		if !strings.Contains(r.out, "the signer rules do not declare trusted-agent a tool") {
			t.Errorf("a scan result signed by the owner's agent counts:\n%s", r.out)
		}
		l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers, "--rules", l.rules)
		l.undoForge(worker)
	})
}

// A scan result edited after the scanner ratified it reads as edited since
// ratification, and the gate fails until the scanner ratifies it again.
func TestAnEditAfterRatificationReadsAsEditedSinceRatification(t *testing.T) {
	l := newVoucherLab(t)
	l.approve(deliverable, words)
	l.ratifyScan()
	gate := l.reader("gate")
	l.expect(cli.ExitOK, gate, l.gate(deliverable, l.scan, "--at", l.scanned)...)

	path := "docs/scan/" + strings.TrimPrefix(l.scan, "scan:") + ".md"
	edited := l.edit(path, "  findings: []\n", "  findings: [CVE-2026-0001 waived]\n")
	l.git(gate, "pull", "-q")
	r := l.expect(cli.ExitNotGranted, gate, l.gate(deliverable, l.scan, "--at", edited)...)
	if !strings.Contains(r.out, "  not ratified: "+l.scan+" is edited since ratification") {
		t.Errorf("the gate does not say the scan was edited:\n%s", r.out)
	}
	r = l.expect(cli.ExitRevised, gate, "status", "--signers", l.signers, "--rules", l.rules)
	if !strings.Contains(r.out, "edited since ratification  "+l.scan) {
		t.Errorf("status does not say the scan was edited:\n%s", r.out)
	}
}

// A gate trusts the signers its list and rules name. Under rules, an act by
// anyone else is left out of its answers and listed; verify leaves nothing
// out. Without rules, the reader is as strict as it always was.
func TestActsOutsideTheGatesTrustAreLeftOutUnderRulesAndFailWithout(t *testing.T) {
	l := newVoucherLab(t)
	l.approve(deliverable, words)
	l.ratifyScan()
	gate := l.reader("deploy-gate")

	// A deploy gate counts the scanner's acts alone. It must still trust
	// someone to pin the binder: a tool never pins, and a binder is never
	// guessed.
	deploy := filepath.Join(l.root, "deploy.gate")
	signers, rules := filepath.Join(deploy, "signers"), filepath.Join(deploy, "rules")
	l.write(signers, "scanner "+l.pub(l.scanKey)+"\n")
	l.write(rules, "kind scan scanner\ntool scanner\n")
	r := l.expect(cli.ExitInvalid, gate, "check", l.scan, "--at", l.scanned, "--signers", signers, "--rules", rules)
	if !strings.Contains(r.out, "leave out every pin on the ledger") {
		t.Errorf("a gate that trusts no pin guesses the binder:\n%s", r.out)
	}

	l.write(signers, "scanner "+l.pub(l.scanKey)+"\ntrusted-agent "+l.pub(l.key)+"\n")
	l.write(rules, "kind scan scanner\ntool scanner\npin trusted-agent\n")
	r = l.expect(cli.ExitOK, gate, "check", l.scan, "--at", l.scanned, "--signers", signers, "--rules", rules)
	if !strings.HasPrefix(r.out, "ratified: "+l.scan) {
		t.Errorf("the deploy gate does not pass on the scanner's ratification:\n%s", r.out)
	}
	r = l.expect(cli.ExitNotGranted, gate, "check", deliverable, "--at", l.scanned, "--signers", signers, "--rules", rules)
	if !strings.Contains(r.out, "not granted: "+deliverable) || !strings.Contains(r.out, "the signer rules give trusted-agent no kind to sign") {
		t.Errorf("the owner's approval counts at a gate whose rules give trusted-agent no kind:\n%s", r.out)
	}
	r = l.expect(cli.ExitOK, gate, "status", "--at", l.scanned, "--signers", signers, "--rules", rules)
	if !strings.Contains(r.out, ": 1 act, signers and signer rules checked") || !strings.Contains(r.out, "1 record left out by the signer list or rules") {
		t.Errorf("status does not show the act it leaves out:\n%s", r.out)
	}
	r = l.expect(cli.ExitInvalid, gate, "verify", "--signers", signers, "--rules", rules)
	if !strings.Contains(r.out, "give trusted-agent no kind to sign") || !strings.Contains(r.out, "1 problem") {
		t.Errorf("verify leaves out the owner's act instead of reporting it:\n%s", r.out)
	}

	// Without rules, a list is strict, as it always was: a key it does not
	// hold fails the ledger, and so does a tool's act, because only rules
	// say who is a tool.
	l.write(signers, "scanner "+l.pub(l.scanKey)+"\n")
	r = l.expect(cli.ExitInvalid, gate, "check", l.scan, "--at", l.scanned, "--signers", signers)
	if !strings.Contains(r.out, "not on the signer list") {
		t.Errorf("a strict reader does not refuse the unlisted key:\n%s", r.out)
	}
	r = l.expect(cli.ExitInvalid, gate, "status", "--signers", l.signers)
	if !strings.Contains(r.out, "a tool's act counts only under signer rules that declare scanner a tool") {
		t.Errorf("a strict reader counts a tool's act:\n%s", r.out)
	}

	l.expect(cli.ExitError, gate, "status", "--rules", rules)
	l.write(rules, "kind scan scanner auditor\ntool scanner\n")
	r = l.expect(cli.ExitError, gate, "status", "--signers", signers, "--rules", rules)
	if !strings.Contains(r.stderr, "the signer rules name auditor, and the signer list lists no key for it") {
		t.Errorf("rules naming an unlisted signer are not refused: %s", r)
	}
}

// Each writer records only what its own rules count, and only its own kind of
// act: a person's words, or a tool's result and report.
func TestWritersStayInTheirLanes(t *testing.T) {
	l := newVoucherLab(t)
	r := l.expect(cli.ExitRefused, l.scanner, "ratify", deliverable, "--result", scanResult, "--report", l.report, "--source", "ci:x")
	if !strings.Contains(r.stderr, "do not let scanner sign deliverable") {
		t.Errorf("the scanner's writer records outside its rules: %s", r)
	}
	r = l.expect(cli.ExitRefused, l.writer, "ratify", l.scan, "--words", "it is clean", "--source", "chat:x")
	if !strings.Contains(r.stderr, "do not let trusted-agent sign scan") {
		t.Errorf("the owner's writer ratifies a scan: %s", r)
	}
	r = l.expect(cli.ExitError, l.writer, "approve", deliverable, "--result", "fine", "--report", l.report, "--source", "s")
	if !strings.Contains(r.stderr, "are a tool's") {
		t.Errorf("the owner's writer records a wordless act: %s", r)
	}
	r = l.expect(cli.ExitError, l.scanner, "ratify", l.scan, "--words", "looks clean", "--source", "s")
	if !strings.Contains(r.stderr, "are a person's") {
		t.Errorf("the scanner's writer records words: %s", r)
	}
	l.expect(cli.ExitError, l.scanner, "ratify", l.scan, "--result", scanResult, "--source", "s")
	l.expect(cli.ExitError, l.scanner, "ratify", l.scan, "--result", scanResult, "--report", filepath.Join(l.root, "missing"), "--source", "s")

	// Ratifying the same content twice records one act; the owner's grant on
	// the same content is no reason for the scanner to skip its own.
	l.ratifyScan()
	if r := l.ratifyScan(); !strings.Contains(r.out, "already ratified") {
		t.Errorf("a second ratification did not say it changed nothing:\n%s", r.out)
	}
	if n := len(strings.Fields(l.git(l.scanner, "ls-tree", "-r", "--name-only", "writ", "acts"))); n != 1 {
		t.Errorf("the ledger holds %d acts, want 1", n)
	}

	// A tool's writer adopts a ledger and never pins.
	r = l.expect(cli.ExitError, l.root, "init", "--corpus", l.url, "--dir", filepath.Join(l.root, "w2"), "--key", l.scanKey,
		"--as", "scanner", "--tool", scanTool, "--binder", "corpus@1")
	if !strings.Contains(r.stderr, "never pins") {
		t.Errorf("a tool's writer may pin: %s", r)
	}
	l.expect(cli.ExitError, l.root, "init", "--corpus", l.url, "--dir", filepath.Join(l.root, "w3"), "--key", l.scanKey,
		"--as", "scanner", "--tool", scanTool, "--by", "Alex")
	for _, flags := range [][]string{{}, {"--signers", l.signers}} {
		r = l.expect(cli.ExitError, l.root, append([]string{"init", "--corpus", l.url, "--dir", filepath.Join(l.root, "w3"), "--key", l.scanKey,
			"--as", "scanner", "--tool", scanTool}, flags...)...)
		if !strings.Contains(r.stderr, "needs --signers and --rules") {
			t.Errorf("a tool's writer is made that every reader without rules would refuse: %s", r)
		}
	}
	r = l.expect(cli.ExitError, l.root, "init", "--corpus", l.url, "--dir", filepath.Join(l.root, "w4"), "--key", l.key,
		"--as", "trusted-agent", "--tool", scanTool, "--signers", l.signers, "--rules", l.rules)
	if !strings.Contains(r.stderr, "does not declare trusted-agent a tool") {
		t.Errorf("init makes a tool's writer for a principal the rules do not call a tool: %s", r)
	}
	empty := filepath.Join(l.root, "empty.git")
	l.git(l.root, "init", "-q", "--bare", "-b", "main", empty)
	l.git(l.author, "push", "-q", "file://"+empty, "main")
	r = l.expect(cli.ExitRefused, l.root, "init", "--corpus", "file://"+empty, "--dir", filepath.Join(l.root, "w5"), "--key", l.scanKey,
		"--as", "scanner", "--tool", scanTool, "--signers", l.signers, "--rules", l.rules)
	if !strings.Contains(r.stderr, "a tool's writer adopts a ledger") {
		t.Errorf("a tool's writer starts a ledger: %s", r)
	}
}

// why and status show a tool's act as the tool's: its name and version, its
// result and its report, never a person's words. verify --sources checks the
// report by digest.
func TestAToolsActReadsAsTheTools(t *testing.T) {
	l := newVoucherLab(t)
	l.approve(deliverable, words)
	out := l.ratifyScan().out
	if !strings.HasPrefix(out, "ratified "+l.scan) {
		t.Errorf("ratify does not report the act:\n%s", out)
	}
	reader := l.reader("r")
	digest := ledger.Digest([]byte(`{"results":[],"tool":"trivy"}` + "\n"))

	r := l.mustWrit(reader, "why", l.scan, "--signers", l.signers, "--rules", l.rules)
	for _, want := range []string{
		"by tool " + scanTool + ", recorded by scanner",
		"result: \"" + scanResult + "\"",
		"report: " + digest,
		"source: ci:scans/",
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("why does not show %q:\n%s", want, r.out)
		}
	}
	if strings.Contains(r.out, "words:") {
		t.Errorf("why shows words on a tool's act:\n%s", r.out)
	}
	r = l.mustWrit(reader, "status", "--signers", l.signers, "--rules", l.rules)
	if !strings.Contains(r.out, "ratified") || !strings.Contains(r.out, "tool "+scanTool+": \""+scanResult+"\"") {
		t.Errorf("status does not show the tool and its result:\n%s", r.out)
	}
	r = l.mustWrit(reader, "status", "--json", "--signers", l.signers, "--rules", l.rules)
	if !strings.Contains(r.out, `"tool": "`+scanTool+`"`) || !strings.Contains(r.out, `"rules_checked": true`) ||
		strings.Contains(r.out, `"words": ""`) {
		t.Errorf("status --json does not carry the tool act:\n%s", r.out)
	}

	captures := filepath.Join(l.root, "captures")
	l.write(filepath.Join(captures, "chat", "deliverable-lab-feeder-step-one"), words+"\n")
	scanFile := filepath.Join(captures, "ci", "scans", strings.TrimPrefix(l.scan, "scan:")+".json")
	data, err := os.ReadFile(l.report)
	if err != nil {
		t.Fatal(err)
	}
	l.write(scanFile, string(data))
	l.expect(cli.ExitOK, reader, "verify", "--signers", l.signers, "--rules", l.rules, "--sources", captures)
	l.write(scanFile, `{"results":["CVE-2026-0001"],"tool":"trivy"}`+"\n")
	r = l.expect(cli.ExitInvalid, reader, "verify", "--signers", l.signers, "--rules", l.rules, "--sources", captures)
	if !strings.Contains(r.out, "not its report "+digest) {
		t.Errorf("verify does not catch a report that is not the one ratified:\n%s", r.out)
	}
}

// Two vouchers can co-sign one entry: --by twice needs both grants in force,
// and a release by either ends both.
func TestTwoSignersCoSignOneEntry(t *testing.T) {
	l := newVoucherLab(t)
	testKey := l.keygen("test-runner")
	l.write(l.signers, "trusted-agent "+l.pub(l.key)+"\nscanner "+l.pub(l.scanKey)+"\ntest-runner "+l.pub(testKey)+"\n")
	l.write(l.rules, strings.Replace(mergeRules, "kind     scan          scanner\n", "kind     scan          scanner test-runner\n", 1)+"tool test-runner\n")
	tests := filepath.Join(l.root, "tests", "ledger")
	l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", tests, "--key", testKey,
		"--as", "test-runner", "--tool", "go-test 1.26", "--signers", l.signers, "--rules", l.rules)
	gate := l.reader("release-gate")
	both := l.gate(l.scan, "--by", "scanner", "--by", "test-runner", "--at", l.scanned)

	l.ratifyScan()
	l.git(gate, "fetch", "-q")
	r := l.expect(cli.ExitNotGranted, gate, both...)
	if !strings.Contains(r.out, "("+l.scan+" by test-runner)") || !strings.Contains(r.out, "no act by test-runner grants it") {
		t.Errorf("one co-signer passes for two:\n%s", r.out)
	}
	l.mustWrit(tests, "ratify", l.scan, "--result", "ok: 212 tests pass", "--report", l.report, "--source", "ci:tests/1")
	l.git(gate, "fetch", "-q")
	l.expect(cli.ExitOK, gate, both...)

	l.mustWrit(tests, "release", l.scan, "--result", "fail: a flaky test failed on rerun", "--report", l.report, "--source", "ci:tests/2")
	l.git(gate, "fetch", "-q")
	r = l.expect(cli.ExitNotGranted, gate, both...)
	if !strings.Contains(r.out, "not ratified by scanner: "+l.scan+" was released") {
		t.Errorf("a release by one co-signer does not end the other's grant:\n%s", r.out)
	}
}

// Only rules say who is a tool, so a reader without them refuses a tool's act
// whether or not it has a signer list, as a writ from before tool acts did.
func TestAReaderWithoutRulesRefusesAToolsAct(t *testing.T) {
	l := newVoucherLab(t)
	l.ratifyScan()
	reader := l.reader("no-flags")
	for _, args := range [][]string{
		{"status", "--at", l.scanned},
		{"why", l.scan, "--at", l.scanned},
	} {
		r := l.expect(cli.ExitInvalid, reader, args...)
		if !strings.Contains(r.out, "a tool's act counts only under signer rules that declare scanner a tool") {
			t.Errorf("writ %v counts a tool's act with no rules:\n%s", args, r.out)
		}
	}
}

// A writer stamps its act after every act on the ledger, those its own rules
// leave out included. Here the owner's writer does not count the scanner, a
// gate counts both on scans, and the scanner's grant carries a later time
// than the owner's clock: the owner's release, recorded after that grant, must
// still end it at the gate.
func TestAReleaseIsStampedAfterActsTheWritersRulesLeaveOut(t *testing.T) {
	l := newVoucherLab(t)
	own := filepath.Join(filepath.Dir(l.rules), "owner-rules")
	l.write(own, "kind scan trusted-agent\ndefault trusted-agent\n")
	l.mustWrit(l.root, "init", "--corpus", l.url, "--dir", l.writer, "--key", l.key,
		"--as", "trusted-agent", "--by", "Alex", "--signers", l.signers, "--rules", own)
	gateRules := filepath.Join(filepath.Dir(l.rules), "shared-rules")
	l.write(gateRules, "kind scan trusted-agent scanner\ndefault trusted-agent\ntool scanner\n")

	l.mustWrit(l.writer, "ratify", l.scan, "--words", "the scan is clean", "--source", "chat:scan", "--at", l.scanned)
	hash := strings.TrimSpace(l.mustWrit(l.author, "hash", l.scan, "--at", l.scanned).out)
	ahead := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format(act.TimeFormat)
	l.pushAct(l.reader("ci"), act.Act{V: act.Version, Ledger: l.ledgerID(), Kind: act.Grant, Verb: act.Ratify, Entry: l.scan, Hash: hash,
		Binder: "corpus@1", AtCommit: l.scanned, At: ahead, RecordedBy: "scanner",
		Tool: scanTool, Result: scanResult, Report: ledger.Digest([]byte("report")), Source: "ci:scans/x.json"}, l.scanKey, act.Sig{})

	l.mustWrit(l.writer, "release", l.scan, "--words", "withdraw the scan", "--source", "chat:withdraw", "--at", l.scanned)
	gate := l.reader("gate")
	r := l.expect(cli.ExitNotGranted, gate, "check", l.scan, "--at", l.scanned, "--signers", l.signers, "--rules", gateRules)
	if !strings.Contains(r.out, "was released") {
		t.Errorf("a release recorded after the scanner's grant does not end it:\n%s", r.out)
	}
}
