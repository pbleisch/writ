// Package ledger reads and writes the act ledger: an orphan branch (named writ
// by default) in the corpus's own repository, holding one signed file per act,
// the signed pin that names the binder readers use, and the signed ledger
// record that names the ledger itself, which every record on it names in turn.
//
// Readers need no key and no configuration: they read the branch a plain clone
// or fetch brings. Each signer records acts from the writer clone `writ init`
// made for it, and pushes each one as it records it.
package ledger

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/gitx"
	"github.com/pbleisch/writ/internal/ids"
	"github.com/pbleisch/writ/internal/rules"
	"github.com/pbleisch/writ/internal/sig"
	"github.com/pbleisch/writ/internal/signers"
)

// DefaultBranch is the ledger branch's name. Git refuses a ref component
// starting with a dot, so ".writ" is not possible.
const DefaultBranch = "writ"

// ReadmePath is the one file on the branch that is not a record. It says what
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

// Ledger is every act, pin and set-aside on a ledger tip, and its ledger
// record.
type Ledger struct {
	Ref Ref
	// LedgerRecord is the ledger's record, as read: nil when the tip holds
	// none, or one that does not parse.
	LedgerRecord *act.LedgerRecord
	Records      []act.Record
	// Pins are the binder pins, oldest first. The last one is in force.
	Pins []act.PinRecord
	// Asides are the set-asides: after Admit, those the reader counts,
	// ordered by path.
	Asides []act.AsideRecord
	// Problems are files that are not well-formed records, or whose
	// signatures fail the reader's trust, and set-asides that break their
	// rules. They are left out of every answer rather than guessed at, and
	// the ledger fails verification.
	Problems []Problem
	// LeftOut are well-formed, intact records the reader does not count: by
	// a signer the gate does not trust, by one acting outside its rules, or
	// recorded on another ledger. They change no standing and fail nothing,
	// except verify, which leaves nothing out.
	LeftOut []LeftOut
	// Files are every file at the tip, as a file witness sees them.
	Files []gitx.TreeFile
	// SetAside are the files counted set-asides take out of every answer:
	// whether the reader would have counted them, left them out or found them
	// a problem, they are none of those now. They stay on the branch.
	SetAside []SetAside

	// targets holds the bytes of every file a set-aside names that is on the
	// tip, by path.
	targets map[string][]byte
	// self is the ledger the reader counts its ledger record for, once Admit
	// has: the ledger every record must belong to.
	self *act.Ledger
}

// ID is the id of this ledger, as its counted ledger record names it, or ""
// before Admit or when the reader counts no ledger record.
func (l *Ledger) ID() string {
	if l.self == nil {
		return ""
	}
	return l.self.ID
}

// SetAside is a file a counted set-aside takes out of every answer.
type SetAside struct {
	Path string
	// What the file appears to be, and the entry it names when it reads as
	// an act: shown, never trusted.
	What  string
	Entry string
	// Was is what the reader would have made of it: counted, left out (and
	// why), or a problem (and why).
	Was string
	// Act is the file read as an act, when it is exactly one writ wrote.
	Act *act.Record
	// By is the set-aside that takes it out.
	By act.AsideRecord
}

func (s SetAside) String() string {
	return fmt.Sprintf("%s: %s (was %s); set aside by %s", s.Path, s.What, s.Was, AsideLine(s.By))
}

// AsideLine names a set-aside record in one line: its id, authority and who
// made it.
func AsideLine(r act.AsideRecord) string {
	a := r.Aside
	return fmt.Sprintf("%s %s, %s, by %s, recorded by %s", a.Authority, short(r.ID()), a.At, a.Who(), a.RecordedBy)
}

// SetAsideOn are the files set aside that read as acts on one entry.
func (l *Ledger) SetAsideOn(entry string) []SetAside {
	var out []SetAside
	for _, s := range l.SetAside {
		if s.Entry == entry {
			out = append(out, s)
		}
	}
	return out
}

// Clone copies the ledger as read, so a writer can admit it with a record it
// has not committed yet.
func (l *Ledger) Clone() *Ledger {
	c := *l
	c.Records = slices.Clone(l.Records)
	c.Pins = slices.Clone(l.Pins)
	c.Asides = slices.Clone(l.Asides)
	c.Problems = slices.Clone(l.Problems)
	c.LeftOut = slices.Clone(l.LeftOut)
	c.SetAside = slices.Clone(l.SetAside)
	c.targets = maps.Clone(l.targets)
	return &c
}

// WithAside is the ledger as read with one more set-aside, whose target's
// bytes are target (nil when the path is not on the tip).
func (l *Ledger) WithAside(rec act.AsideRecord, target []byte) *Ledger {
	c := l.Clone()
	c.Asides = append(c.Asides, rec)
	if c.targets == nil {
		c.targets = map[string][]byte{}
	}
	if target != nil {
		c.targets[rec.Aside.Target] = target
	}
	return c
}

// LeftOut is a record the reader does not count, and why.
type LeftOut struct {
	Path string
	// Entry is the entry the act names, "" for a pin.
	Entry  string
	Detail string
	// Foreign is set on a record from another ledger, which no signer list
	// or rules could make count here.
	Foreign bool
}

func (o LeftOut) String() string { return o.Path + ": " + o.Detail }

// LeftOutOn are the acts on one entry the reader leaves out.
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
	actPath   = regexp.MustCompile(`^acts/[0-9]{4}/[0-9a-f]{64}\.json$`)
	pinPath   = regexp.MustCompile(`^pins/[0-9a-f]{64}\.json$`)
	asidePath = regexp.MustCompile(`^asides/[0-9]{4}/[0-9a-f]{64}\.json$`)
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
	l := &Ledger{Ref: ref, Files: files, targets: map[string][]byte{}}
	var blobIDs []string
	var acts, pins, asides []gitx.TreeFile
	byPath := map[string]gitx.TreeFile{}
	var ledgerFile *gitx.TreeFile
	for _, f := range files {
		byPath[f.Path] = f
		switch {
		case f.Path == ReadmePath && f.Mode == "100644":
		case f.Path == act.LedgerPath && f.Mode == "100644":
			ledgerFile = &f
			blobIDs = append(blobIDs, f.Blob)
		case actPath.MatchString(f.Path) && f.Mode == "100644":
			acts = append(acts, f)
			blobIDs = append(blobIDs, f.Blob)
		case pinPath.MatchString(f.Path) && f.Mode == "100644":
			pins = append(pins, f)
			blobIDs = append(blobIDs, f.Blob)
		case asidePath.MatchString(f.Path) && f.Mode == "100644":
			asides = append(asides, f)
			blobIDs = append(blobIDs, f.Blob)
		default:
			l.Problems = append(l.Problems, Problem{Path: f.Path, Detail: "is not part of a writ ledger"})
		}
	}
	blobs, err := r.ReadBlobs(blobIDs)
	if err != nil {
		return nil, err
	}
	for _, f := range asides {
		rec, err := act.ParseAside(f.Path, blobs[f.Blob])
		if err != nil {
			l.Problems = append(l.Problems, Problem{Path: f.Path, Detail: err.Error()})
			continue
		}
		l.Asides = append(l.Asides, rec)
	}
	// The bytes of every file a set-aside names, whatever the file is.
	var more []string
	for _, a := range l.Asides {
		if f, ok := byPath[a.Aside.Target]; ok {
			if _, read := blobs[f.Blob]; !read && !slices.Contains(more, f.Blob) {
				more = append(more, f.Blob)
			}
		}
	}
	extra, err := r.ReadBlobs(more)
	if err != nil {
		return nil, err
	}
	maps.Copy(blobs, extra)
	for _, a := range l.Asides {
		if f, ok := byPath[a.Aside.Target]; ok {
			l.targets[f.Path] = blobs[f.Blob]
		}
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
	if ledgerFile != nil {
		rec, err := act.ParseLedger(ledgerFile.Path, blobs[ledgerFile.Blob])
		if err != nil {
			l.Problems = append(l.Problems, Problem{Path: ledgerFile.Path, Detail: err.Error()})
		} else {
			l.LedgerRecord = &rec
		}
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
	// Signers is the signer list. Without it, a record's signature is not
	// checked at all: its envelope names its key by fingerprint, and only the
	// list holds the keys.
	Signers *signers.Signers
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
	why, err := t.verify(rec.Act.Path(), rec.Sig, rec.Act.RecordedBy, rec.Act.Canonical(), act.Namespace)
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
	why, err := t.verify(p.Pin.Path(), p.Sig, p.Pin.RecordedBy, p.Pin.Canonical(), act.Namespace)
	if err != nil || why != "" {
		return why, err
	}
	if t.Rules != nil {
		return t.Rules.AdmitPin(p.Pin), nil
	}
	return "", nil
}

// LedgerRecord says whether a reader with this trust counts a ledger record,
// as Pin does. It decides which ledger this is, as a pin decides how its
// entries are hashed, so under rules it counts from those who may pin.
func (t Trust) LedgerRecord(r act.LedgerRecord) (string, error) {
	l := r.Ledger
	why, err := t.verify(act.LedgerPath, r.Sig, l.RecordedBy, l.Canonical(), act.Namespace)
	if err != nil || why != "" {
		return why, err
	}
	if t.Rules != nil {
		return t.Rules.AdmitPinner(l.RecordedBy), nil
	}
	return "", nil
}

// Aside says whether a reader with this trust counts a set-aside's
// signature and signer, as Act does; whether its target is one it may set
// aside is Admit's question. A recovery set-aside must be signed under
// writ-recover@v1 by a key whose line names that namespace itself. One by its
// own authority is signed like an act, and counts only where its signer's
// acts could.
func (t Trust) Aside(rec act.AsideRecord) (string, error) {
	a := rec.Aside
	why, err := t.verify(a.Path(), rec.Sig, a.RecordedBy, a.Canonical(), a.Namespace())
	if err != nil || why != "" || a.Authority == act.Recovery {
		return why, err
	}
	p := a.RecordedBy
	switch {
	case t.Rules == nil && a.IsTool():
		return "", fmt.Errorf("a tool's set-aside counts only under signer rules that declare %s a tool (pass --signers and --rules)", p)
	case t.Rules == nil:
	case !t.Rules.Names(p):
		return fmt.Sprintf("the signer rules give %s no kind to sign", p), nil
	case a.IsTool() != t.Rules.IsTool(p):
		return fmt.Sprintf("the signer rules do not count a set-aside of this shape from %s", p), nil
	}
	return "", nil
}

// verify checks a record's signature and its signer. The envelope names its
// key by fingerprint, so without a signer list there is no key to check it
// against. Under signer rules, a record by a principal the list does not name,
// signed by a key it does not hold, is outside the gate's trust and left out;
// a known key under another name, or a known name under another key, is a
// forgery. The envelope's algorithm must be the listed key's. A recovery
// record's key must be listed for its namespace by name. A record signed by a
// key the list retires is left out unless its path is in the key's record
// set.
func (t Trust) verify(path string, s act.Sig, principal string, canonical []byte, namespace string) (string, error) {
	if t.Signers == nil {
		return "", nil
	}
	key, listed := t.Signers.Key(s.Key)
	switch {
	case !listed && t.Rules != nil && !t.Signers.Names(principal):
		return fmt.Sprintf("recorded by %s with key %s, neither of which the signer list names", principal, s.Key), nil
	case !listed:
		return "", fmt.Errorf("key %s is not on the signer list", s.Key)
	case s.Alg != key.Algorithm():
		return "", fmt.Errorf("the signature names algorithm %s, and the signer list's key %s is %s", s.Alg, s.Key, key.Algorithm())
	case namespace == act.RecoverNamespace:
		if err := t.Signers.CheckExplicit(key, principal, namespace); err != nil {
			return "", err
		}
	default:
		if err := t.Signers.Check(key, principal, namespace); err != nil {
			return "", err
		}
	}
	if err := sig.Verify(key, namespace, canonical, s.Value); err != nil {
		return "", err
	}
	if r := t.Signers.Retired(key); r != nil && !r.Holds(path) {
		return fmt.Sprintf("signed with key %s, which the signer list retires, and outside its record set %s", s.Key, r.File), nil
	}
	return "", nil
}

// Admit sorts every record by the reader's trust: one that fails it moves to
// Problems, one the signer rules do not count moves to LeftOut, and the rest
// are what every answer is made from. Then each counted set-aside takes its
// target out of all three, into SetAside.
func (l *Ledger) Admit(t Trust) {
	ad := admission{l: l, trust: t, acts: map[string]act.Record{}, pins: map[string]bool{},
		asides: map[string]act.AsideRecord{}, verdicts: map[string]*asideVerdict{}}
	selfProblems := l.admitLedgerRecord(t)

	kept := l.Records[:0]
	for _, rec := range l.Records {
		why, err := t.Act(rec)
		path := rec.Act.Path()
		foreign := l.foreign(path, rec.Act.Bound(), rec.Act.Ledger)
		switch {
		case err != nil:
			l.Problems = append(l.Problems, Problem{Path: path, Detail: err.Error()})
		case foreign != "":
			l.LeftOut = append(l.LeftOut, LeftOut{Path: path, Entry: rec.Act.Entry, Detail: foreign, Foreign: true})
		case why != "":
			l.LeftOut = append(l.LeftOut, LeftOut{Path: path, Entry: rec.Act.Entry, Detail: why})
		default:
			kept = append(kept, rec)
			ad.acts[path] = rec
		}
	}
	l.Records = kept
	pins := l.Pins[:0]
	for _, p := range l.Pins {
		why, err := t.Pin(p)
		path := p.Pin.Path()
		foreign := l.foreign(path, p.Pin.Bound(), p.Pin.Ledger)
		switch {
		case err != nil:
			l.Problems = append(l.Problems, Problem{Path: path, Detail: err.Error()})
		case foreign != "":
			l.LeftOut = append(l.LeftOut, LeftOut{Path: path, Detail: foreign, Foreign: true})
		case why != "":
			l.LeftOut = append(l.LeftOut, LeftOut{Path: path, Detail: why})
		default:
			pins = append(pins, p)
			ad.pins[path] = true
		}
	}
	l.Pins = pins

	for _, a := range l.Asides {
		ad.asides[a.Aside.Path()] = a
	}
	var counted []act.AsideRecord
	for _, a := range l.Asides {
		v := ad.verdict(a.Aside.Path())
		switch {
		case v.problem != "":
			l.Problems = append(l.Problems, Problem{Path: a.Aside.Path(), Detail: v.problem})
		case v.leftOut != "":
			l.LeftOut = append(l.LeftOut, LeftOut{Path: a.Aside.Path(), Detail: v.leftOut, Foreign: v.foreign})
		default:
			counted = append(counted, a)
		}
	}
	sort.Slice(counted, func(i, j int) bool { return counted[i].Aside.Path() < counted[j].Aside.Path() })
	l.Asides = counted
	l.setAside()
	// After setAside, so no set-aside can clear them: they are the gate's
	// configuration, or the ledger record, disagreeing with the ledger.
	l.Problems = append(l.Problems, l.missingRetired(t)...)
	l.Problems = append(l.Problems, l.missingSealed()...)

	// A ledger with no pin reads as corpus@1 because it was made before pins.
	// One whose every pin is left out is not that ledger: its binder is
	// unknown to this reader, never guessed. A pin from another ledger was
	// never this ledger's.
	leftOutPins := slices.ContainsFunc(l.LeftOut, func(o LeftOut) bool { return !o.Foreign && pinPath.MatchString(o.Path) })
	if len(l.Pins) == 0 && leftOutPins {
		l.Problems = append(l.Problems, Problem{Detail: "the signer rules leave out every pin on the ledger, so the binder it pins is unknown here; name who may pin on a pin line"})
	}
	l.Problems = append(l.Problems, selfProblems...)
}

// noLedgerRecord is why a ledger with no ledger record fails verification.
const noLedgerRecord = "the ledger has no ledger record, so a record copied from another ledger could not be told " +
	"from its own; writ 0.2.0 made this ledger, and a person's writer seals it by running writ init again"

// admitLedgerRecord decides which ledger this is: the one its ledger record
// names, when the reader counts the record. Without one counted, no record
// can be told to belong here, and the ledger fails verification: it returns
// the problem that says why, for Admit to add after the records' own.
func (l *Ledger) admitLedgerRecord(t Trust) []Problem {
	l.self = nil
	r := l.LedgerRecord
	if r == nil {
		if slices.ContainsFunc(l.Files, func(f gitx.TreeFile) bool { return f.Path == act.LedgerPath }) {
			return nil // the file is there, and is already a problem
		}
		return []Problem{{Path: act.LedgerPath, Detail: noLedgerRecord}}
	}
	why, err := t.LedgerRecord(*r)
	switch {
	case err != nil:
		return []Problem{{Path: act.LedgerPath, Detail: err.Error()}}
	case why != "":
		return []Problem{{Path: act.LedgerPath, Detail: "this reader leaves the ledger record out, so which ledger this is is unknown here: " + why}}
	}
	l.self = &r.Ledger
	return nil
}

// foreign says why a record does not belong to this ledger, or "" when it
// does. A record of this writ's version names the ledger it was recorded on.
// One writ 0.2.0 made names none, and belongs only if the ledger record seals
// it: it was on the ledger when the ledger was sealed. Without a counted
// ledger record nothing can be told, and the problem that says so stops
// every answer.
func (l *Ledger) foreign(path string, bound bool, ledger string) string {
	switch {
	case l.self == nil, bound && ledger == l.self.ID, !bound && l.self.Seals(path):
		return ""
	case bound:
		return fmt.Sprintf("recorded on ledger %s, and this is ledger %s: a record from another ledger counts for nothing here", short(ledger), short(l.self.ID))
	}
	return fmt.Sprintf("names no ledger, and ledger %s's record does not seal it: it was not on this ledger when the ledger was sealed, "+
		"so it counts for nothing here", short(l.self.ID))
}

// missingSealed are the records the ledger record seals that are not on the
// tip. They were on it when it was sealed, so one missing was removed since.
func (l *Ledger) missingSealed() []Problem {
	if l.self == nil {
		return nil
	}
	onTip := map[string]bool{}
	for _, f := range l.Files {
		onTip[f.Path] = true
	}
	var out []Problem
	for _, p := range l.self.Sealed {
		if !onTip[p] {
			out = append(out, Problem{Path: p, Detail: "the ledger record seals it, and the ledger holds no such record"})
		}
	}
	return out
}

// missingRetired are the records a retired key's record set names that are
// not on the tip. The set was listed at a verified tip, so a record missing
// from it was removed since, or the set names a file the ledger never held;
// either way this reader cannot vouch for the tip.
func (l *Ledger) missingRetired(t Trust) []Problem {
	if t.Signers == nil {
		return nil
	}
	onTip := map[string]bool{}
	for _, f := range l.Files {
		if IsRecordPath(f.Path) {
			onTip[f.Path] = true
		}
	}
	var out []Problem
	for _, r := range t.Signers.Retirements() {
		for _, p := range r.Paths {
			if !onTip[p] {
				out = append(out, Problem{Path: p, Detail: fmt.Sprintf("the record set %s of retired key %s lists it, and the ledger holds no such record", r.File, r.Key.Fingerprint())})
			}
		}
	}
	return out
}

// IsRecordPath reports whether path is where the ledger keeps an act, a pin,
// a set-aside or its ledger record.
func IsRecordPath(path string) bool {
	return path == act.LedgerPath || actPath.MatchString(path) || pinPath.MatchString(path) || asidePath.MatchString(path)
}

// SignedBy are the paths of every act, pin and set-aside on the ledger, and
// its ledger record, signed with key, sorted: what a retired key's record set
// lists. It reads the ledger as Read returns it, before Admit sorts anything
// out, so a record set aside is listed too. A record is matched by the key its envelope names; whether
// its signature verifies is Admit's question.
func (l *Ledger) SignedBy(key sig.PublicKey) []string {
	want := key.Fingerprint()
	var out []string
	add := func(path string, s act.Sig) {
		if s.Key == want {
			out = append(out, path)
		}
	}
	for _, r := range l.Records {
		add(r.Act.Path(), r.Sig)
	}
	for _, p := range l.Pins {
		add(p.Pin.Path(), p.Sig)
	}
	for _, a := range l.Asides {
		add(a.Aside.Path(), a.Sig)
	}
	if l.LedgerRecord != nil {
		add(act.LedgerPath, l.LedgerRecord.Sig)
	}
	sort.Strings(out)
	return out
}

// setAside takes the target of every counted set-aside out of the records,
// the pins, the problems and the left out, saying what each was.
func (l *Ledger) setAside() {
	by := map[string]act.AsideRecord{}
	for _, a := range l.Asides {
		if _, ok := by[a.Aside.Target]; !ok {
			by[a.Aside.Target] = a
		}
	}
	if len(by) == 0 {
		return
	}
	was := map[string]string{}
	l.Records = slices.DeleteFunc(l.Records, func(r act.Record) bool {
		_, gone := by[r.Act.Path()]
		if gone {
			was[r.Act.Path()] = "counted"
		}
		return gone
	})
	l.Pins = slices.DeleteFunc(l.Pins, func(p act.PinRecord) bool { _, gone := by[p.Pin.Path()]; return gone })
	l.Problems = slices.DeleteFunc(l.Problems, func(p Problem) bool {
		_, gone := by[p.Path]
		if gone && p.Path != "" {
			was[p.Path] = "a problem: " + p.Detail
		}
		return gone && p.Path != ""
	})
	l.LeftOut = slices.DeleteFunc(l.LeftOut, func(o LeftOut) bool {
		_, gone := by[o.Path]
		if gone {
			was[o.Path] = "left out: " + o.Detail
		}
		return gone
	})
	for _, a := range l.Asides {
		target := a.Aside.Target
		what, entry := act.Describe(target, l.targets[target])
		w := was[target]
		if w == "" {
			w = "nothing a reader counts"
		}
		s := SetAside{Path: target, What: what, Entry: entry, Was: w, By: a}
		if rec, err := act.Parse(target, l.targets[target]); err == nil {
			s.Act = &rec
		}
		l.SetAside = append(l.SetAside, s)
	}
	sort.SliceStable(l.SetAside, func(i, j int) bool { return l.SetAside[i].Path < l.SetAside[j].Path })
}

// admission is one Admit's working state: what the reader counts before any
// set-aside applies, and each set-aside's verdict as it is reached.
type admission struct {
	l        *Ledger
	trust    Trust
	acts     map[string]act.Record // counted acts, by path
	pins     map[string]bool       // counted pins, by path
	asides   map[string]act.AsideRecord
	verdicts map[string]*asideVerdict
}

// asideVerdict is a set-aside's place: counted when neither problem nor
// leftOut is set. A set-aside from another ledger is left out as foreign.
type asideVerdict struct {
	problem, leftOut string
	foreign          bool
}

// verdict decides whether the set-aside at path counts. Whether a recovery
// set-aside may take another set-aside out depends on whether that one
// counts, so verdicts are reached on demand. A set-aside names its target by
// a hash of the target's bytes, and its own path is a hash of its own bytes,
// so two set-asides cannot name each other; a cycle is refused all the same.
func (ad *admission) verdict(path string) *asideVerdict {
	if v, ok := ad.verdicts[path]; ok {
		if v == nil {
			return &asideVerdict{problem: "it is part of a cycle of set-asides"}
		}
		return v
	}
	ad.verdicts[path] = nil
	rec := ad.asides[path]
	v := &asideVerdict{}
	why, err := ad.trust.Aside(rec)
	foreign := ad.l.foreign(path, rec.Aside.Bound(), rec.Aside.Ledger)
	switch {
	case err != nil:
		v.problem = err.Error()
	case foreign != "":
		v.leftOut, v.foreign = foreign, true
	case why != "":
		v.leftOut = why
	default:
		v.problem = ad.targetRule(rec)
	}
	ad.verdicts[path] = v
	return v
}

// targetRule says why a set-aside may not take its target out, or "" when it
// may. The target must be on the tip with exactly the bytes the set-aside
// names. By its own authority, a signer sets aside only a counted grant it
// recorded itself, of its own shape; by recovery, anything but a counted pin,
// which would change how every entry is hashed, the counted ledger record,
// which says which ledger this is, or a counted set-aside, which is never
// undone.
func (ad *admission) targetRule(rec act.AsideRecord) string {
	a := rec.Aside
	data, ok := ad.l.targets[a.Target]
	switch {
	case !ok:
		return fmt.Sprintf("its target %s is not on the ledger", a.Target)
	case act.FileSHA256(data) != a.TargetSHA256:
		return fmt.Sprintf("its target %s holds other bytes than it names (%s, not %s)", a.Target, act.FileSHA256(data), a.TargetSHA256)
	}
	if a.Authority == act.Recovery {
		switch {
		case ad.pins[a.Target]:
			return fmt.Sprintf("its target %s is a counted pin, which no set-aside takes out", a.Target)
		case a.Target == act.LedgerPath && ad.l.self != nil:
			return fmt.Sprintf("its target %s is the counted ledger record, which no set-aside takes out", a.Target)
		case asidePath.MatchString(a.Target):
			if _, parsed := ad.asides[a.Target]; parsed {
				if v := ad.verdict(a.Target); v.problem == "" && v.leftOut == "" {
					return fmt.Sprintf("its target %s is a counted set-aside, and a set-aside is never undone", a.Target)
				}
			}
		}
		return ""
	}
	target, counted := ad.acts[a.Target]
	switch {
	case !counted:
		return fmt.Sprintf("its target %s is not an act this reader counts, and by its own authority a signer sets aside only its own counted grant; anything else needs the recovery key", a.Target)
	case target.Act.Kind != act.Grant:
		return fmt.Sprintf("its target %s is a release, and by its own authority a signer sets aside only its own counted grant; a release needs the recovery key", a.Target)
	case target.Act.RecordedBy != a.RecordedBy:
		return fmt.Sprintf("its target %s was recorded by %s, not %s, and by its own authority a signer sets aside only its own grant; another signer's act needs the recovery key", a.Target, target.Act.RecordedBy, a.RecordedBy)
	case target.Act.IsTool() != a.IsTool():
		return fmt.Sprintf("its target %s is not of its own shape: a person's grant is set aside with words, a tool's with its result", a.Target)
	}
	return ""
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
