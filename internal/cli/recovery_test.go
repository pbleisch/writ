package cli_test

// These are the defects the ledger recovery design found in writ as it was
// (transcripts 2d, 2e, 3a and 4a there): failures no recovery mechanism should
// have to rescue.

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
)

const (
	notesDecision = "decision:0001-notes-live-in-a-corpus"
	workDecision  = "decision:0003-work-is-committed-through-a-deliverable"
	endOfFormat   = "9999-12-31T23:59:59Z"
)

// ratification is a well-formed ratification of entry at commit, dated at, by
// principal.
func (l *lab) ratification(entry, commit, at, principal string) act.Act {
	l.t.Helper()
	return act.Act{V: act.Version, Ledger: l.ledgerID(), Kind: act.Grant, Verb: act.Ratify, Entry: entry,
		Hash: strings.TrimSpace(l.mustWrit(l.writer, "hash", entry).out), Binder: "corpus@1",
		AtCommit: commit, At: at, By: "Alex", RecordedBy: principal,
		Words: "ratify it", Source: "chat:" + strings.ReplaceAll(at, ":", "-")}
}

// A writer stamps each act after every act on the ledger. An act dated a
// little ahead of the clock (another writer's skew) moves the stamp along; one
// dated far ahead, up to the last second the format can hold, stops the writer
// with a refusal that names it, rather than a stamp out of the format. Reading
// is untouched, and a write that records nothing is not refused.
func TestAFarFutureActIsRefusedByName(t *testing.T) {
	l := newLab(t)
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	planter := l.reader("planter")

	skewed := l.ratification(notesDecision, commit, time.Now().UTC().Add(time.Hour).Format(act.TimeFormat), "trusted-agent")
	l.pushAct(planter, skewed, l.key, act.Sig{})
	l.mustWrit(l.writer, "release", deliverable, "--words", "drop step 1", "--source", "chat:drop")
	l.approve(deliverable, words)

	for _, at := range []string{time.Now().UTC().Add(72 * time.Hour).Format(act.TimeFormat), endOfFormat} {
		future := l.ratification(notesDecision, commit, at, "trusted-agent")
		l.git(planter, "pull", "-q", "--ff-only", "origin", "writ")
		l.pushAct(planter, future, l.key, act.Sig{})

		gate := l.reader("gate-" + at[:4])
		l.expect(cli.ExitOK, gate, "verify", "--signers", l.signers)
		l.expect(cli.ExitOK, gate, "check", deliverable, "--at", commit, "--signers", l.signers)

		r := l.expect(cli.ExitRefused, l.writer, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
		for _, want := range []string{future.Path(), "recorded by trusted-agent", "is dated " + at, "more than a day past this writer's clock"} {
			if !strings.Contains(r.stderr, want) {
				t.Errorf("act dated %s: the refusal does not say %q: %s", at, want, r)
			}
		}
		if strings.Contains(r.stderr, "RFC 3339") {
			t.Errorf("act dated %s: the writer stamped past the format instead of refusing: %s", at, r)
		}
		if r := l.approve(deliverable, words); !strings.Contains(r.out, "already approved") {
			t.Errorf("act dated %s: a write that records nothing changed: %s", at, r)
		}
	}
}

// Under signer rules, an act by a principal and key the list does not know is
// left out by the gate and counts for nothing; it still dates the ledger, so
// the owner's writer refuses by name rather than stamping past it.
func TestAFarFutureActTheRulesLeaveOutIsRefusedByName(t *testing.T) {
	l := newVoucherLab(t)
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	rogue := l.keygen("rogue")

	planted := l.ratification(workDecision, commit, endOfFormat, "rogue")
	l.pushAct(l.reader("planter"), planted, rogue, act.Sig{})

	gate := l.reader("gate")
	l.expect(cli.ExitOK, gate, l.gate(deliverable, "--at", commit)...)
	r := l.expect(cli.ExitNotGranted, gate, l.gate(workDecision, "--at", commit)...)
	if !strings.Contains(r.out, "left out by the signer list or rules") {
		t.Errorf("the gate does not leave the planted act out:\n%s", r.out)
	}

	r = l.expect(cli.ExitRefused, l.writer, "approve", workDecision, "--words", "approve 0003", "--source", "chat:w")
	for _, want := range []string{planted.Path(), "recorded by rogue", "is dated " + endOfFormat} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("the refusal does not say %q: %s", want, r)
		}
	}
}

// When the forge loses the ledger branch, the writer's next sync notices,
// says so, and re-publishes the ledger it holds, rather than calling a forge
// with no ledger in step.
func TestSyncRepublishesALedgerTheForgeLost(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)
	tip := l.git(l.writer, "rev-parse", "refs/heads/writ")

	l.git(l.root, "--git-dir", l.forge, "update-ref", "-d", "refs/heads/writ")
	gate := l.reader("gate")
	l.expect(cli.ExitNoLedger, gate, "verify", "--signers", l.signers)

	r := l.mustWrit(l.writer, "sync")
	if strings.Contains(r.out, "in step") {
		t.Errorf("sync calls a forge with no ledger in step: %s", r)
	}
	if !strings.Contains(r.stderr, "the forge no longer has the ledger branch") || !strings.Contains(r.out, "pushed the ledger") {
		t.Errorf("sync does not say it re-published a lost ledger: %s", r)
	}
	if got := l.git(l.root, "--git-dir", l.forge, "for-each-ref", "--format=%(objectname)", "refs/heads/writ"); got != tip {
		t.Fatalf("the forge's ledger is %q after sync, want %s", got, tip)
	}
	l.git(gate, "fetch", "-q")
	l.expect(cli.ExitOK, gate, "verify", "--signers", l.signers, "--since", tip)

	if r := l.mustWrit(l.writer, "sync"); !strings.Contains(r.out, "in step") || r.stderr != "" {
		t.Errorf("a second sync is not quietly in step: %s", r)
	}
}

// writ init blames the signer rules for an unknown binder only when there are
// rules and they leave the pins out. A pin whose key is not on the list is
// named, with or without rules.
func TestInitNamesWhyNoPinCounts(t *testing.T) {
	l := newLab(t)
	l.approve(deliverable, words)

	// The key is rotated by replacing it under the same principal: the pin
	// the old key signed no longer verifies.
	k2 := l.keygen("supervisor-k2")
	rotated := filepath.Join(l.root, "agent-home", "signers.k2")
	l.write(rotated, "trusted-agent "+l.pub(k2)+"\n")
	r := l.expect(cli.ExitRefused, l.root, "init", "--corpus", l.url, "--dir", l.writer, "--key", k2,
		"--as", "trusted-agent", "--by", "Alex", "--signers", rotated)
	if !strings.Contains(r.stderr, "pins/") || !strings.Contains(r.stderr, "is not on the signer list") || strings.Contains(r.stderr, "signer rules") {
		t.Errorf("init does not name the pin whose key is unlisted: %s", r)
	}

	// Rules that let only another signer pin leave out every pin: that is
	// the rules' doing, and init says so.
	notary := l.keygen("notary")
	signers := filepath.Join(l.root, "agent-home", "signers.notary")
	l.write(signers, "trusted-agent "+l.pub(l.key)+"\nnotary "+l.pub(notary)+"\n")
	rules := filepath.Join(l.root, "agent-home", "rules.notary")
	l.write(rules, "default trusted-agent\npin notary\n")
	r = l.expect(cli.ExitRefused, l.root, "init", "--corpus", l.url, "--dir", l.writer, "--key", l.key,
		"--as", "trusted-agent", "--by", "Alex", "--signers", signers, "--rules", rules)
	if !strings.Contains(r.stderr, "the signer rules leave out every pin on the ledger") {
		t.Errorf("init does not say the rules leave out every pin: %s", r)
	}
}
