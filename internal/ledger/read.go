// Package ledger reads and writes the act ledger: an orphan branch (named writ
// by default) in the corpus's own repository, holding one signed file per act
// and the signed pin that names the binder readers use.
//
// Readers need no key and no configuration: they read the branch a plain clone
// or fetch brings. Each signer records acts from the writer clone `writ init`
// made for it, and pushes each one as it records it.
package ledger

import (
	"errors"
	"fmt"
	"regexp"
	"sort"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/gitx"
	"github.com/pbleisch/writ/internal/ids"
	"github.com/pbleisch/writ/internal/rules"
	"github.com/pbleisch/writ/internal/sshsig"
)

// DefaultBranch is the ledger branch's name. Git refuses a ref component
// starting with a dot, so ".writ" is not possible.
const DefaultBranch = "writ"

// ReadmePath is the one file on the branch that is not an act. It says what
// the branch is to a person browsing the forge.
const ReadmePath = "README.md"

// ErrNoLedger is a repository where the ledger branch is not present. It is
// never the same as an empty ledger: "nobody fetched it" is not "nothing was
// granted".
var ErrNoLedger = errors.New("no ledger")

// NoLedgerError says which refs were looked for.
type NoLedgerError struct{ Looked []string }

func (e *NoLedgerError) Error() string {
	return fmt.Sprintf("no ledger here: none of %v exists. Fetch it with: git fetch origin %s",
		e.Looked, DefaultBranch)
}

func (e *NoLedgerError) Unwrap() error { return ErrNoLedger }

// Ref is the ledger a reader settled on.
type Ref struct {
	// Name is the ref or revision read, for messages.
	Name string
	// Tip is its commit.
	Tip string
}

// Resolve finds the ledger to read. An explicit revision wins. Otherwise the
// local branch and the remote-tracking branch are both candidates: when only
// one exists it is read, and when both do the one that contains the other is
// read. Two that have diverged are an error, because either answer could be
// wrong.
func Resolve(r gitx.Repo, branch, remote, explicit string) (Ref, error) {
	if explicit != "" {
		tip, err := r.Commit(explicit)
		if err != nil {
			return Ref{}, &NoLedgerError{Looked: []string{explicit}}
		}
		return Ref{Name: explicit, Tip: tip}, nil
	}
	local := "refs/heads/" + branch
	tracking := "refs/remotes/" + remote + "/" + branch
	lt, err := r.RefCommit(local)
	if err != nil {
		return Ref{}, err
	}
	rt, err := r.RefCommit(tracking)
	if err != nil {
		return Ref{}, err
	}
	switch {
	case lt == "" && rt == "":
		return Ref{}, &NoLedgerError{Looked: []string{local, tracking}}
	case rt == "":
		return Ref{Name: branch, Tip: lt}, nil
	case lt == "" || lt == rt:
		return Ref{Name: remote + "/" + branch, Tip: rt}, nil
	}
	if ok, err := r.IsAncestor(rt, lt); err != nil {
		return Ref{}, err
	} else if ok {
		return Ref{Name: branch, Tip: lt}, nil
	}
	if ok, err := r.IsAncestor(lt, rt); err != nil {
		return Ref{}, err
	} else if ok {
		return Ref{Name: remote + "/" + branch, Tip: rt}, nil
	}
	return Ref{}, fmt.Errorf("%s and %s have diverged; run writ sync in the writer clone, or name one with --ledger", local, tracking)
}

// Problem is something wrong with the ledger, located by path.
type Problem struct {
	Path   string
	Detail string
}

func (p Problem) String() string {
	if p.Path == "" {
		return p.Detail
	}
	return p.Path + ": " + p.Detail
}

// Ledger is every act and pin on a ledger tip.
type Ledger struct {
	Ref     Ref
	Records []act.Record
	// Pins are the binder pins, oldest first. The last one is in force.
	Pins []act.PinRecord
	// Problems are files that are not well-formed acts or pins, or whose
	// signatures fail the reader's trust. They are left out of every answer
	// rather than guessed at, and the ledger fails verification.
	Problems []Problem
	// LeftOut are well-formed, intact acts and pins the reader's signer rules
	// do not count: by a signer the gate does not trust, or by one acting
	// outside its rules. They change no standing and fail nothing, except
	// verify, which leaves nothing out.
	LeftOut []LeftOut
	// Files are every file at the tip, as a file witness sees them.
	Files []gitx.TreeFile
}

// LeftOut is an act or a pin the signer rules do not count, and why.
type LeftOut struct {
	Path string
	// Entry is the entry the act names, "" for a pin.
	Entry  string
	Detail string
}

func (o LeftOut) String() string { return o.Path + ": " + o.Detail }

// LeftOutOn are the acts on one entry the signer rules leave out.
func (l *Ledger) LeftOutOn(entry string) []LeftOut {
	var out []LeftOut
	for _, o := range l.LeftOut {
		if o.Entry == entry {
			out = append(out, o)
		}
	}
	return out
}

var (
	actPath = regexp.MustCompile(`^acts/[0-9]{4}/[0-9a-f]{64}\.json$`)
	pinPath = regexp.MustCompile(`^pins/[0-9a-f]{64}\.json$`)
)

// Binder is the binder the ledger pins: the latest pin's, or corpus@1 when
// nothing was ever pinned (a ledger made before pins existed).
func (l *Ledger) Binder() ids.Binder {
	if len(l.Pins) == 0 {
		return ids.Corpus
	}
	b, _ := ids.ParseBinder(l.Pins[len(l.Pins)-1].Pin.Binder)
	return b
}

// Pinned reports whether the ledger holds a pin at all.
func (l *Ledger) Pinned() bool { return len(l.Pins) > 0 }

// Read reads every act at the ledger's tip.
func Read(r gitx.Repo, ref Ref) (*Ledger, error) {
	files, err := r.LsTree(ref.Tip)
	if err != nil {
		return nil, err
	}
	l := &Ledger{Ref: ref, Files: files}
	var blobIDs []string
	var acts, pins []gitx.TreeFile
	for _, f := range files {
		switch {
		case f.Path == ReadmePath && f.Mode == "100644":
		case actPath.MatchString(f.Path) && f.Mode == "100644":
			acts = append(acts, f)
			blobIDs = append(blobIDs, f.Blob)
		case pinPath.MatchString(f.Path) && f.Mode == "100644":
			pins = append(pins, f)
			blobIDs = append(blobIDs, f.Blob)
		default:
			l.Problems = append(l.Problems, Problem{Path: f.Path, Detail: "is not part of a writ ledger"})
		}
	}
	blobs, err := r.ReadBlobs(blobIDs)
	if err != nil {
		return nil, err
	}
	for _, f := range acts {
		rec, err := act.Parse(f.Path, blobs[f.Blob])
		if err != nil {
			l.Problems = append(l.Problems, Problem{Path: f.Path, Detail: err.Error()})
			continue
		}
		l.Records = append(l.Records, rec)
	}
	for _, f := range pins {
		rec, err := act.ParsePin(f.Path, blobs[f.Blob])
		if err != nil {
			l.Problems = append(l.Problems, Problem{Path: f.Path, Detail: err.Error()})
			continue
		}
		l.Pins = append(l.Pins, rec)
	}
	Order(l.Records)
	OrderPins(l.Pins)
	return l, nil
}

// OrderPins sorts pins by when they were made, then by id.
func OrderPins(pins []act.PinRecord) {
	sort.SliceStable(pins, func(i, j int) bool {
		if pins[i].Pin.At != pins[j].Pin.At {
			return pins[i].Pin.At < pins[j].Pin.At
		}
		return pins[i].ID() < pins[j].ID()
	})
}

// Order sorts acts by when they happened, then by id. Readers never fold by
// file or commit order.
func Order(recs []act.Record) {
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].Act.At != recs[j].Act.At {
			return recs[i].Act.At < recs[j].Act.At
		}
		return recs[i].ID() < recs[j].ID()
	})
}

// Trust is what a reader trusts: a signer list, and the gate's signer rules
// when it has them.
type Trust struct {
	// Signers is the signer list. Without it, an act or a pin is checked only
	// to be intact under the key it names.
	Signers *sshsig.Signers
	// Rules, when set, are the gate's signer rules, and need Signers. Without
	// them a reader is strict: every act and pin must be signed by a key the
	// list names for its principal, when there is a list, and a tool's act is
	// refused, list or none, because only rules say who is a tool.
	Rules *rules.Rules
}

// Check reports what the signer list and the rules leave unsaid: a principal
// the rules name must be on the list.
func (t Trust) Check() error {
	if t.Rules == nil {
		return nil
	}
	if t.Signers == nil {
		return errors.New("signer rules need a signer list: only the list says which key is which signer")
	}
	for _, p := range t.Rules.Principals() {
		if !t.Signers.Names(p) {
			return fmt.Errorf("the signer rules name %s, and the signer list lists no key for it", p)
		}
	}
	return nil
}

// Act says whether a reader with this trust counts an act. An error is a
// problem: the act is broken, or forges an identity the list knows. A reason
// without an error is an act the signer rules leave out.
func (t Trust) Act(rec act.Record) (string, error) {
	why, err := t.verify(rec.Sig, rec.Act.RecordedBy, rec.Act.Canonical())
	if err != nil || why != "" {
		return why, err
	}
	switch {
	case t.Rules != nil:
		return t.Rules.Admit(rec.Act), nil
	case rec.Act.IsTool():
		return "", fmt.Errorf("a tool's act counts only under signer rules that declare %s a tool (pass --signers and --rules)", rec.Act.RecordedBy)
	}
	return "", nil
}

// Pin says whether a reader with this trust counts a pin, as Act does.
func (t Trust) Pin(p act.PinRecord) (string, error) {
	why, err := t.verify(p.Sig, p.Pin.RecordedBy, p.Pin.Canonical())
	if err != nil || why != "" {
		return why, err
	}
	if t.Rules != nil {
		return t.Rules.AdmitPin(p.Pin), nil
	}
	return "", nil
}

// verify checks a record's signature and its signer. Under signer rules, a
// record by a principal the list does not name, signed by a key it does not
// hold, is outside the gate's trust and left out; a known key under another
// name, or a known name under another key, is a forgery.
func (t Trust) verify(armored, principal string, canonical []byte) (string, error) {
	sig, err := sshsig.Parse(armored)
	if err != nil {
		return "", err
	}
	var why string
	switch {
	case t.Signers == nil:
	case t.Rules != nil && !t.Signers.Names(principal) && !t.Signers.Holds(sig.PublicKey):
		why = fmt.Sprintf("recorded by %s with key %s, neither of which the signer list names", principal, sshsig.Fingerprint(sig.PublicKey))
	default:
		if err := t.Signers.Check(sig, principal, act.Namespace); err != nil {
			return "", err
		}
	}
	if err := sig.Verify(canonical, act.Namespace); err != nil {
		return "", err
	}
	return why, nil
}

// Admit sorts every act and pin by the reader's trust: one that fails it
// moves to Problems, one the signer rules do not count moves to LeftOut, and
// the rest are what every answer is made from.
func (l *Ledger) Admit(t Trust) {
	kept := l.Records[:0]
	for _, rec := range l.Records {
		why, err := t.Act(rec)
		switch {
		case err != nil:
			l.Problems = append(l.Problems, Problem{Path: rec.Act.Path(), Detail: err.Error()})
		case why != "":
			l.LeftOut = append(l.LeftOut, LeftOut{Path: rec.Act.Path(), Entry: rec.Act.Entry, Detail: why})
		default:
			kept = append(kept, rec)
		}
	}
	l.Records = kept
	pins := l.Pins[:0]
	leftOut := 0
	for _, p := range l.Pins {
		why, err := t.Pin(p)
		switch {
		case err != nil:
			l.Problems = append(l.Problems, Problem{Path: p.Pin.Path(), Detail: err.Error()})
		case why != "":
			l.LeftOut = append(l.LeftOut, LeftOut{Path: p.Pin.Path(), Detail: why})
			leftOut++
		default:
			pins = append(pins, p)
		}
	}
	l.Pins = pins
	// A ledger with no pin reads as corpus@1 because it was made before pins.
	// One whose every pin is left out is not that ledger: its binder is
	// unknown to this reader, never guessed.
	if len(pins) == 0 && leftOut > 0 {
		l.Problems = append(l.Problems, Problem{Detail: "the signer rules leave out every pin on the ledger, so the binder it pins is unknown here; name who may pin on a pin line"})
	}
}

// For returns every act on one entry, in order.
func (l *Ledger) For(entry string) []act.Record {
	var out []act.Record
	for _, rec := range l.Records {
		if rec.Act.Entry == entry {
			out = append(out, rec)
		}
	}
	return out
}
