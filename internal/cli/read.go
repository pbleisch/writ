package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/binder"
	"github.com/pbleisch/writ/internal/ids"
	"github.com/pbleisch/writ/internal/ledger"
)

func (a *app) status(args []string) error {
	var o readerOpts
	var asJSON bool
	fs := newFlags("status", a)
	o.register(fs, true)
	o.registerTrust(fs, "the signer list; acts not signed by a listed key are refused")
	o.registerWitness(fs)
	fs.BoolVar(&asJSON, "json", false, "print a JSON document")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return exit(ExitError, "status takes no entry; use writ why <entry>")
	}
	rd, err := a.reader(o)
	if err != nil {
		return err
	}
	l, trust, err := rd.ledger()
	if err != nil {
		return err
	}
	commit, err := rd.commit()
	if err != nil {
		return err
	}
	b, err := rd.binder(l.Binder())
	if err != nil {
		return err
	}
	listing, err := b.list(commit)
	if err != nil {
		return err
	}
	standings := ledger.Derive(listing, l.Records, b.ID)

	code := ExitOK
	for _, s := range standings {
		if s.State == ledger.Revised || s.State == ledger.Unbinding {
			code = ExitRevised
		}
	}
	if len(l.Problems) > 0 {
		code = ExitInvalid
	}

	v := statusView{l: l, trust: trust, binder: b.ID, commit: commit, listing: listing, standings: standings}
	if asJSON {
		if err := a.statusJSON(v, code); err != nil {
			return err
		}
	} else {
		a.statusText(v)
	}
	if rd.cfg != nil {
		a.unpublished(rd)
	}
	return quiet(code)
}

// statusView is what status shows.
type statusView struct {
	l         *ledger.Ledger
	trust     ledger.Trust
	binder    ids.Binder
	commit    string
	listing   *binder.Listing
	standings []ledger.Standing
}

func (a *app) statusText(v statusView) {
	trust := "signatures not checked (pass --signers)"
	switch {
	case v.trust.Rules != nil:
		trust = "signers and signer rules checked"
	case v.trust.Signers != nil:
		trust = "signers checked"
	}
	asides := ""
	if n := len(v.l.SetAside); n > 0 {
		asides = fmt.Sprintf(", %d file%s set aside", n, plural(n, "", "s"))
	}
	a.printf("ledger %s at %s: %d act%s%s, %s\n", v.l.Ref.Name, short(v.l.Ref.Tip), len(v.l.Records), plural(len(v.l.Records), "", "s"), asides, trust)
	a.printf("binder %s at %s\n\n", v.binder, short(v.commit))

	tw := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	revised := 0
	for _, s := range v.standings {
		detail := shortHash(s.Hash)
		switch s.State {
		case ledger.Granted:
			if t := s.Act.Act; t.IsTool() {
				detail += fmt.Sprintf("  %s: %q", t.Who(), t.Result)
			}
		case ledger.Revised:
			revised++
			detail = "granted " + grantedHash(s.Act, s.Binder) + ", now " + shortHash(s.Hash)
			if s.Act.Act.BinderOf() != s.Binder {
				detail += " by " + s.Binder
			}
		case ledger.Unbinding:
			revised++
			detail = "granted " + grantedHash(s.Act, s.Binder) + "; " + s.Unhashable
		case ledger.Absent:
			detail = "granted " + grantedHash(s.Act, s.Binder) + "; no such entry at this commit"
		case ledger.Retired:
			detail = s.Act.Act.At
		case ledger.Never:
			if s.Unhashable != "" {
				detail = s.Unhashable
			}
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", s.Word(), s.Entry, detail)
	}
	_ = tw.Flush()
	if len(v.standings) == 0 {
		a.printf("no entry the binder can bind\n")
	}
	if revised > 0 {
		a.printf("\n%d granted entr%s edited since %s grant\n", revised, plural(revised, "y", "ies"), plural(revised, "its", "their"))
	}
	if n := len(v.listing.Problems); n > 0 {
		a.printf("\nthe binder skipped %d file%s that %s not an entry (status --json lists them)\n", n, plural(n, "", "s"), plural(n, "is", "are"))
	}
	a.listSetAside(v.l.SetAside)
	a.leftOut(v.l.LeftOut)
	for _, p := range v.l.Problems {
		a.printf("! %s\n", p)
	}
}

// setAside lists files counted set-asides take out of every answer: each
// file, what it appears to be and what it was here, and the record that set
// it aside, with its words and source.
func (a *app) listSetAside(out []ledger.SetAside) {
	if len(out) == 0 {
		return
	}
	a.printf("\n%d file%s set aside, counting for nothing here:\n", len(out), plural(len(out), "", "s"))
	for _, s := range out {
		a.printf("  %s: %s (was %s)\n", s.Path, s.What, s.Was)
		a.asideBy(s.By, "    ")
	}
}

// asideBy says which record set a file aside, with its words and source, or
// a tool's result, report and source.
func (a *app) asideBy(r act.AsideRecord, indent string) {
	a.printf("%sset aside by %s\n", indent, ledger.AsideLine(r))
	if r.Aside.IsTool() {
		a.printf("%s  result: %q\n%s  report: %s\n%s  source: %s\n", indent, r.Aside.Result, indent, r.Aside.Report, indent, r.Aside.Source)
		return
	}
	a.printf("%s  words: %q\n%s  source: %s\n", indent, r.Aside.Words, indent, r.Aside.Source)
}

// leftOut lists records the signer rules leave out, those signed by a
// retired key outside its record set, and those from another ledger. They
// fail nothing but verify, so they are shown, never counted.
func (a *app) leftOut(out []ledger.LeftOut) {
	var trust, foreign []ledger.LeftOut
	for _, o := range out {
		if o.Foreign {
			foreign = append(foreign, o)
		} else {
			trust = append(trust, o)
		}
	}
	for _, list := range []struct {
		out  []ledger.LeftOut
		head string
	}{{trust, "left out by the signer list or rules"}, {foreign, "from another ledger"}} {
		if len(list.out) == 0 {
			continue
		}
		a.printf("\n%d record%s %s, counting for nothing here:\n", len(list.out), plural(len(list.out), "", "s"), list.head)
		for _, o := range list.out {
			a.printf("  %s\n", o)
		}
	}
}

// grantedHash names the hash a grant recorded, and its binder when that is
// not the binder answering now.
func grantedHash(r *act.Record, now string) string {
	out := shortHash(r.Act.Hash)
	if b := r.Act.BinderOf(); b != now {
		out += " by " + b
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

type jsonAct struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Verb     string `json:"verb,omitempty"`
	Hash     string `json:"hash,omitempty"`
	Binder   string `json:"binder,omitempty"`
	AtCommit string `json:"at_commit"`
	At       string `json:"at"`
	By       string `json:"by,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Recorder string `json:"recorded_by"`
	Words    string `json:"words,omitempty"`
	Result   string `json:"result,omitempty"`
	Report   string `json:"report,omitempty"`
	Source   string `json:"source"`
}

func toJSONAct(r *act.Record) *jsonAct {
	if r == nil {
		return nil
	}
	a := r.Act
	return &jsonAct{ID: r.ID(), Kind: a.Kind, Verb: a.Verb, Hash: a.Hash, Binder: a.BinderOf(),
		AtCommit: a.AtCommit, At: a.At, By: a.By, Tool: a.Tool, Recorder: a.RecordedBy,
		Words: a.Words, Result: a.Result, Report: a.Report, Source: a.Source}
}

type jsonAside struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	Authority string `json:"authority"`
	At        string `json:"at"`
	By        string `json:"by,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Recorder  string `json:"recorded_by"`
	Words     string `json:"words,omitempty"`
	Result    string `json:"result,omitempty"`
	Report    string `json:"report,omitempty"`
	Source    string `json:"source"`
}

func toJSONAside(r act.AsideRecord) jsonAside {
	a := r.Aside
	return jsonAside{ID: r.ID(), Path: a.Path(), Authority: a.Authority, At: a.At, By: a.By, Tool: a.Tool,
		Recorder: a.RecordedBy, Words: a.Words, Result: a.Result, Report: a.Report, Source: a.Source}
}

func (a *app) statusJSON(v statusView, code int) error {
	type entry struct {
		Entry      string     `json:"entry"`
		Kind       string     `json:"kind"`
		State      string     `json:"state"`
		Word       string     `json:"word"`
		Hash       string     `json:"hash,omitempty"`
		Unhashable string     `json:"unhashable,omitempty"`
		Act        *jsonAct   `json:"act,omitempty"`
		Grants     []*jsonAct `json:"grants,omitempty"`
	}
	type problem struct {
		Path    string `json:"path,omitempty"`
		Entry   string `json:"entry,omitempty"`
		Detail  string `json:"detail"`
		Foreign bool   `json:"foreign,omitempty"`
	}
	type setAside struct {
		Path  string    `json:"path"`
		Entry string    `json:"entry,omitempty"`
		What  string    `json:"what"`
		Was   string    `json:"was"`
		By    jsonAside `json:"by"`
	}
	type binderDoc struct {
		Pin      string           `json:"pin"`
		At       string           `json:"at"`
		Problems []binder.Problem `json:"problems"`
	}
	doc := struct {
		Schema  string     `json:"schema"`
		Exit    int        `json:"exit"`
		Ledger  any        `json:"ledger"`
		Binder  binderDoc  `json:"binder"`
		Signers bool       `json:"signers_checked"`
		Rules   bool       `json:"rules_checked"`
		Entries []entry    `json:"entries"`
		Aside   []setAside `json:"set_aside"`
		LeftOut []problem  `json:"left_out"`
		Probs   []problem  `json:"problems"`
	}{
		Schema:  "writ/status/v2",
		Exit:    code,
		Ledger:  map[string]any{"ref": v.l.Ref.Name, "tip": v.l.Ref.Tip, "id": v.l.ID(), "acts": len(v.l.Records), "asides": len(v.l.Asides)},
		Binder:  binderDoc{Pin: v.binder.String(), At: v.commit, Problems: v.listing.Problems},
		Signers: v.trust.Signers != nil,
		Rules:   v.trust.Rules != nil,
		Entries: []entry{},
		Aside:   []setAside{},
		LeftOut: []problem{},
		Probs:   []problem{},
	}
	if doc.Binder.Problems == nil {
		doc.Binder.Problems = []binder.Problem{}
	}
	for _, s := range v.standings {
		e := entry{Entry: s.Entry, Kind: s.Kind, State: string(s.State), Word: s.Word(),
			Hash: s.Hash, Unhashable: s.Unhashable, Act: toJSONAct(s.Act)}
		for i := range s.Grants {
			e.Grants = append(e.Grants, toJSONAct(&s.Grants[i]))
		}
		doc.Entries = append(doc.Entries, e)
	}
	for _, x := range v.l.SetAside {
		doc.Aside = append(doc.Aside, setAside{Path: x.Path, Entry: x.Entry, What: x.What, Was: x.Was, By: toJSONAside(x.By)})
	}
	for _, o := range v.l.LeftOut {
		doc.LeftOut = append(doc.LeftOut, problem{Path: o.Path, Entry: o.Entry, Detail: o.Detail, Foreign: o.Foreign})
	}
	for _, p := range v.l.Problems {
		doc.Probs = append(doc.Probs, problem{Path: p.Path, Detail: p.Detail})
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	a.printf("%s\n", data)
	return nil
}

// unpublished warns, in the writer clone, about acts the forge does not have.
func (a *app) unpublished(rd *reader) {
	local, err := a.repo.RefCommit("refs/heads/" + rd.cfg.Branch)
	if err != nil || local == "" {
		return
	}
	remote, err := a.repo.RefCommit("refs/remotes/" + rd.cfg.Remote + "/" + rd.cfg.Branch)
	if err != nil {
		return
	}
	if remote != "" {
		if ok, err := a.repo.IsAncestor(local, remote); err == nil && ok {
			return
		}
	}
	a.warnf("this writer clone holds acts the forge does not have; run writ sync\n")
}

// requirement is one thing a gate requires: a grant in force on an entry, and
// with by, a grant in force from each of those signers.
type requirement struct {
	ref string
	by  []string
}

// check is the gate's question over one or more entries at one commit. Every
// requirement must be met; one command reads one ledger tip and gives one
// exit code, where no result comes before a fail.
func (a *app) check(args []string) error {
	var o readerOpts
	var reqs []requirement
	fs := newFlags("check", a)
	o.register(fs, true)
	o.registerTrust(fs, "the signer list (required)")
	o.registerWitness(fs)
	fs.Func("by", "a signer whose own grant must be in force on the entry it follows (repeatable)", func(p string) error {
		if len(reqs) == 0 {
			return errors.New("--by follows the entry it names a signer for")
		}
		if err := act.ValidPrincipal("--by", p); err != nil {
			return err
		}
		reqs[len(reqs)-1].by = append(reqs[len(reqs)-1].by, p)
		return nil
	})
	for {
		if err := fs.Parse(args); err != nil {
			return exit(ExitError, "%v", err)
		}
		if fs.NArg() == 0 {
			break
		}
		reqs = append(reqs, requirement{ref: fs.Arg(0)})
		args = fs.Args()[1:]
	}
	if len(reqs) == 0 || o.at == "" || o.signers == "" {
		return exit(ExitError, "usage: writ check <entry> [--by <principal>]... [<entry> ...] --at <commit> --signers <file> [--rules <file>] [--witness <file>]")
	}
	rd, err := a.reader(o)
	if err != nil {
		return err
	}
	l, trust, err := rd.ledger()
	if err != nil {
		return err
	}
	for _, r := range reqs {
		for _, p := range r.by {
			if err := byKnown(trust, p); err != nil {
				return err
			}
		}
	}
	if len(l.Problems) > 0 {
		a.printf("no result: the ledger fails verification (%s)\n", l.Problems[0])
		return quiet(ExitInvalid)
	}
	commit, err := rd.commit()
	if err != nil {
		return err
	}
	b, err := rd.binder(l.Binder())
	if err != nil {
		return err
	}

	var lines, failing []string
	var entries []string
	for _, r := range reqs {
		it, err := b.resolve(commit, r.ref)
		if err != nil {
			return err
		}
		if it == nil {
			if kind := ids.Kind(r.ref); kind != "" && trust.Rules != nil {
				for _, p := range r.by {
					if !trust.Rules.Allows(p, kind) {
						return exit(ExitError, "--by %s on %s: the signer rules do not let %s sign %s, so no act of its could count", p, r.ref, p, kind)
					}
				}
			}
			lines = append(lines, fmt.Sprintf("not granted: there is no entry %s at %s", r.ref, short(commit)))
			failing = append(failing, r.ref)
			continue
		}
		if !slices.Contains(entries, it.ID) {
			entries = append(entries, it.ID)
		}
		if len(r.by) == 0 {
			met, line := requireLine(ledger.Of(it.ID, it, l.For(it.ID), b.ID), "", commit)
			lines = append(lines, line)
			if !met {
				failing = append(failing, it.ID)
			}
			continue
		}
		for _, p := range r.by {
			if trust.Rules != nil && !trust.Rules.Allows(p, ids.Kind(it.ID)) {
				return exit(ExitError, "--by %s on %s: the signer rules do not let %s sign %s, so no act of its could count", p, it.ID, p, ids.Kind(it.ID))
			}
			met, line := requireLine(ledger.Of(it.ID, it, ledger.By(l.For(it.ID), p), b.ID), p, commit)
			lines = append(lines, line)
			if !met {
				failing = append(failing, it.ID+" by "+p)
			}
		}
	}

	if len(lines) == 1 {
		a.printf("%s\n", lines[0])
	} else {
		if len(failing) == 0 {
			a.printf("met: all %d requirements at %s\n", len(lines), short(commit))
		} else {
			a.printf("not met: %d of %d requirements at %s (%s)\n", len(failing), len(lines), short(commit), strings.Join(failing, ", "))
		}
		for _, line := range lines {
			a.printf("  %s\n", line)
		}
	}
	var out []ledger.LeftOut
	var aside []ledger.SetAside
	for _, e := range entries {
		out = append(out, l.LeftOutOn(e)...)
		aside = append(aside, l.SetAsideOn(e)...)
	}
	a.listSetAside(aside)
	a.leftOut(out)
	if len(failing) > 0 {
		return quiet(ExitNotGranted)
	}
	return nil
}

// byKnown refuses a --by naming a signer the gate could never count.
func byKnown(t ledger.Trust, p string) error {
	if !t.Signers.Names(p) {
		return exit(ExitError, "--by %s: the signer list lists no key for %s", p, p)
	}
	if t.Rules != nil && !t.Rules.Names(p) {
		return exit(ExitError, "--by %s: the signer rules give %s no kind to sign", p, p)
	}
	return nil
}

// requireLine says whether one entry's standing meets the gate, and why, in
// one line. With by, it is that signer's standing: its own grants, ended by
// any counted release.
func requireLine(s ledger.Standing, by, commit string) (bool, string) {
	qual := ""
	if by != "" {
		qual = " by " + by
	}
	switch s.State {
	case ledger.Granted:
		return true, fmt.Sprintf("%s%s: %s at %s matches act %s (%s, %s, recorded by %s)", s.Word(), qual, s.Entry,
			short(commit), short(s.Act.ID()), s.Act.Act.At, s.Act.Act.Who(), s.Act.Act.RecordedBy)
	case ledger.Revised:
		return false, fmt.Sprintf("not %s%s: %s is %s (granted %s, now %s by %s)", s.GrantWord(), qual, s.Entry,
			s.Word(), grantedHash(s.Act, s.Binder), shortHash(s.Hash), s.Binder)
	case ledger.Retired:
		return false, fmt.Sprintf("not %s%s: %s was released %s", s.GrantWord(), qual, s.Entry, s.Act.Act.At)
	case ledger.Unbinding:
		return false, fmt.Sprintf("not %s%s: %s cannot match a grant: %s", s.GrantWord(), qual, s.Entry, s.Unhashable)
	}
	why := "no act grants it"
	if by != "" {
		why = "no act by " + by + " grants it"
	}
	if s.Unhashable != "" {
		why = s.Unhashable
	}
	return false, fmt.Sprintf("not granted%s: %s: %s", qual, s.Entry, why)
}

func (a *app) verify(args []string) error {
	var o readerOpts
	var since, sources, seed string
	var update bool
	fs := newFlags("verify", a)
	o.register(fs, false)
	o.registerTrust(fs, "the signer list (required)")
	o.registerWitness(fs)
	fs.StringVar(&since, "since", "", "a ledger tip verified before; the ledger must still contain it")
	fs.StringVar(&sources, "sources", "", "a directory of captures; each act's words, or a tool's report, must be in its source")
	fs.BoolVar(&update, "update-witness", false, "when the ledger verifies, rewrite the --witness file from its tip")
	fs.StringVar(&seed, "seed-witness", "", "when the ledger verifies, start a file witness from its tip in this file, which must not exist")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || o.signers == "" {
		return exit(ExitError, "usage: writ verify --signers <file> [--rules <file>] [--since <commit>] [--sources <dir>] [--witness <file> [--update-witness] | --seed-witness <file>]")
	}
	if update && o.witness == "" {
		return exit(ExitError, "--update-witness rewrites the file --witness names, and there is none; start a witness with --seed-witness")
	}
	if seed != "" && o.witness != "" {
		return exit(ExitError, "--seed-witness starts a witness, and --witness checks one; pass one of them")
	}
	rd, err := a.reader(o)
	if err != nil {
		return err
	}
	l, trust, problems, err := a.verification(rd, since)
	if err != nil {
		return err
	}
	if sources != "" {
		// A file set aside is checked no further; the set-aside's own words
		// are checked in its place.
		problems = append(problems, ledger.Words(sources, ledger.SourcedActs(l.Records))...)
		problems = append(problems, ledger.Words(sources, ledger.SourcedAsides(l.Asides))...)
	}
	if len(problems) > 0 {
		for _, p := range problems {
			a.printf("! %s\n", p)
		}
		a.printf("the ledger %s at %s fails verification: %d problem%s\n", l.Ref.Name, short(l.Ref.Tip), len(problems), plural(len(problems), "", "s"))
		a.listSetAside(l.SetAside)
		return quiet(ExitInvalid)
	}
	witnessed := ""
	switch tip := ledger.WitnessOf(l.Files); {
	case seed != "":
		if err := ledger.SeedFileWitness(seed, tip); err != nil {
			return exit(ExitError, "file witness not seeded: %v", err)
		}
		witnessed = fmt.Sprintf("seeded the file witness %s with the %d files at %s", seed, len(tip), short(l.Ref.Tip))
	case update:
		if err := ledger.UpdateFileWitness(o.witness, tip); err != nil {
			return exit(ExitError, "file witness not updated: %v", err)
		}
		witnessed = fmt.Sprintf("updated the file witness %s to the %d files at %s", o.witness, len(tip), short(l.Ref.Tip))
	}
	also := []string{"binder " + l.Binder().String() + pinNote(l), ledgerNote(l)}
	if since != "" {
		also = append(also, "contains "+short(since))
	}
	if o.witness != "" {
		also = append(also, "holds every file the witness lists")
	}
	if sources != "" {
		what := "every act's words are in its source"
		if slices.ContainsFunc(l.Records, func(r act.Record) bool { return r.Act.IsTool() }) ||
			slices.ContainsFunc(l.Asides, func(r act.AsideRecord) bool { return r.Aside.IsTool() }) {
			what = "every act's words, or tool's report, are in its source"
		}
		if len(l.Asides) > 0 {
			what = strings.Replace(what, "every act's", "every act's and set-aside's", 1)
		}
		also = append(also, what)
	}
	signed := "signed by listed signers"
	if trust.Rules != nil {
		signed += " within the signer rules"
	}
	asides := ""
	if n := len(l.Asides); n > 0 {
		asides = fmt.Sprintf(" and %d set-aside%s (%d file%s set aside)", n, plural(n, "", "s"), len(l.SetAside), plural(len(l.SetAside), "", "s"))
	}
	a.printf("verified %d act%s%s on %s at %s: %s, history only adds; %s\n",
		len(l.Records), plural(len(l.Records), "", "s"), asides, l.Ref.Name, short(l.Ref.Tip), signed, strings.Join(also, "; "))
	if witnessed != "" {
		a.printf("%s\n", witnessed)
	}
	a.listSetAside(l.SetAside)
	return nil
}

// verification reads the ledger and finds every problem verify reports but
// the sources': the reader's, every record left out, a history that does not
// only add, and with since, a rewind past it.
func (a *app) verification(rd *reader, since string) (*ledger.Ledger, ledger.Trust, []ledger.Problem, error) {
	l, trust, err := rd.ledger()
	if err != nil {
		return nil, trust, nil, err
	}
	problems := slices.Clone(l.Problems)
	// verify leaves nothing out: a record the signer list or rules would leave
	// out of an answer is one nobody may make.
	for _, out := range l.LeftOut {
		problems = append(problems, ledger.Problem{Path: out.Path, Detail: out.Detail})
	}
	history, err := ledger.AppendOnly(a.repo, l.Ref.Tip)
	if err != nil {
		return nil, trust, nil, err
	}
	problems = append(problems, history...)
	if since != "" {
		w, err := ledger.Witness(a.repo, since, l.Ref.Tip)
		if err != nil {
			return nil, trust, nil, err
		}
		problems = append(problems, w...)
	}
	return l, trust, problems, nil
}

// ledgerNote says which ledger every record verified belongs to, and how
// many came from writ 0.2.0 and count by the ledger record's seal.
func ledgerNote(l *ledger.Ledger) string {
	out := "every record on ledger " + short(l.ID())
	if l.LedgerRecord == nil {
		return out
	}
	if n := len(l.LedgerRecord.Ledger.Sealed); n > 0 {
		out += fmt.Sprintf(" (%d sealed from writ 0.2.0)", n)
	}
	return out
}

// pinNote says how the ledger came to read as its binder.
func pinNote(l *ledger.Ledger) string {
	if !l.Pinned() {
		return " (no pin; a ledger without one reads as corpus@1)"
	}
	return " pinned"
}

func (a *app) why(args []string) error {
	var o readerOpts
	fs := newFlags("why", a)
	o.register(fs, true)
	o.registerTrust(fs, "the signer list")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exit(ExitError, "usage: writ why <entry>")
	}
	rd, err := a.reader(o)
	if err != nil {
		return err
	}
	l, _, err := rd.ledger()
	if err != nil {
		return err
	}
	commit, err := rd.commit()
	if err != nil {
		return err
	}
	b, err := rd.binder(l.Binder())
	if err != nil {
		return err
	}
	id := pos[0]
	it, err := b.resolve(commit, id)
	if err != nil {
		return err
	}
	if it != nil {
		id = it.ID
	}
	s := ledger.Of(id, it, l.For(id), b.ID)
	now := shortHash(s.Hash) + " by " + s.Binder
	switch {
	case it == nil:
		now = "no such entry at this commit"
	case s.Hash == "":
		now = s.Unhashable
	}
	a.printf("%s: %s at %s (%s)\n", s.Entry, s.Word(), short(commit), now)
	// The acts set aside on the entry are part of its history, marked, with
	// the record that set each aside; a set-aside file that is not an act writ
	// wrote is listed after.
	history := slices.Clone(s.Acts)
	asideOf := map[string]act.AsideRecord{}
	var other []ledger.SetAside
	for _, x := range l.SetAsideOn(id) {
		if x.Act == nil {
			other = append(other, x)
			continue
		}
		history = append(history, *x.Act)
		asideOf[x.Path] = x.By
	}
	ledger.Order(history)
	for _, r := range history {
		what := ledger.Participle(r.Act.Verb) + " " + shortHash(r.Act.Hash) + " by " + r.Act.BinderOf()
		if r.Act.Kind == act.Retire {
			what = "released"
		}
		by, aside := asideOf[r.Act.Path()]
		mark := ""
		if aside {
			mark = ", set aside"
		}
		a.printf("\n%s  %s  act %s%s\n", r.Act.At, what, short(r.ID()), mark)
		a.printf("  by %s, recorded by %s, at commit %s\n", r.Act.Who(), r.Act.RecordedBy, short(r.Act.AtCommit))
		if r.Act.IsTool() {
			a.printf("  result: %q\n  report: %s\n  source: %s\n", r.Act.Result, r.Act.Report, r.Act.Source)
		} else {
			a.printf("  words: %q\n  source: %s\n", r.Act.Words, r.Act.Source)
		}
		if aside {
			a.asideBy(by, "  ")
		}
	}
	if len(history) == 0 {
		a.printf("no act names it\n")
	}
	a.listSetAside(other)
	a.leftOut(l.LeftOutOn(id))
	for _, p := range l.Problems {
		a.printf("! %s\n", p)
	}
	if len(l.Problems) > 0 {
		return quiet(ExitInvalid)
	}
	return nil
}

func (a *app) hash(args []string) error {
	var o readerOpts
	fs := newFlags("hash", a)
	o.register(fs, true)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exit(ExitError, "usage: writ hash <entry> [--at <commit>]")
	}
	rd, err := a.reader(o)
	if err != nil {
		return err
	}
	// The ledger's pin names the binder; with no ledger here, the default.
	pin := ids.Corpus
	if ref, err := ledger.Resolve(a.repo, rd.opts.branch, rd.opts.remote, rd.opts.ledgerRev); err == nil {
		l, err := ledger.Read(a.repo, ref)
		if err != nil {
			return err
		}
		l.Admit(ledger.Trust{})
		pin = l.Binder()
	} else if !errors.Is(err, ledger.ErrNoLedger) {
		return err
	}
	commit, err := rd.commit()
	if err != nil {
		return err
	}
	b, err := rd.binder(pin)
	if err != nil {
		return err
	}
	it, err := b.resolve(commit, pos[0])
	if err != nil {
		return err
	}
	if it == nil {
		return exit(ExitError, "no entry %s at %s", pos[0], short(commit))
	}
	if !it.Bound() {
		return exit(ExitRefused, "%s cannot be granted: %s", it.ID, it.Unbindable)
	}
	a.printf("%s\n", it.Hash)
	return nil
}
