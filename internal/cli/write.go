package cli

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/binder"
	"github.com/pbleisch/writ/internal/corpusbinder"
	"github.com/pbleisch/writ/internal/ids"
	"github.com/pbleisch/writ/internal/ledger"
)

// now is the clock acts are stamped with. Tests may replace it.
var now = time.Now

func (a *app) init(args []string) error {
	var o ledger.InitOptions
	var pin string
	fs := newFlags("init", a)
	fs.StringVar(&o.Corpus, "corpus", "", "the corpus repository's URL")
	fs.StringVar(&o.Dir, "dir", "", "where to make the writer clone (or an existing clone of --corpus)")
	fs.StringVar(&o.Key, "key", "", "the signing key: a private key file from writ keygen")
	fs.StringVar(&o.As, "as", "", "the principal acts are recorded by, as signer lists name its key")
	fs.StringVar(&o.By, "by", "", "the person whose acts these are")
	fs.StringVar(&o.Tool, "tool", "", "in place of --by, for a tool's writer: the tool's name and version")
	fs.StringVar(&pin, "binder", "", "the binder to pin, name@version (default: corpus@1 on a new ledger, the existing pin otherwise)")
	fs.StringVar(&o.Branch, "branch", ledger.DefaultBranch, "the ledger branch")
	fs.StringVar(&o.Remote, "remote", "origin", "the remote name in the writer clone")
	fs.StringVar(&o.Base, "base", "main", "the corpus branch acts are computed at by default")
	fs.StringVar(&o.Root, "root", "", "corpus@1 only: the corpus root (found from <dir>/_schema at the base tip otherwise)")
	fs.StringVar(&o.Signers, "signers", "", "a signer list every recorded act must pass")
	fs.StringVar(&o.Rules, "rules", "", "signer rules every recorded act must pass too (needs --signers)")
	fs.StringVar(&o.PushKey, "push-key", "", "an SSH key the writer clone fetches and pushes with")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return exit(ExitError, "init takes flags only")
	}
	if pin != "" {
		if o.Binder, err = ids.ParseBinder(pin); err != nil {
			return exit(ExitError, "--binder: %v", err)
		}
		// Readers will have to open it, so the writer must be able to now.
		if _, err := binder.Open(o.Binder, builtins(o.Root)); err != nil {
			return exit(ExitRefused, "refusing to pin: %v", err)
		}
		if o.Root != "" && o.Binder.Name != corpusbinder.Name {
			return exit(ExitError, "--root is an option of the corpus binder, not of %s", o.Binder)
		}
	}
	o.Now = now
	res, err := ledger.Init(o)
	if err != nil && (res == nil || res.Writer == nil) {
		return err
	}
	w := res.Writer
	corpusPinned := res.Binder == ids.Corpus || (res.Binder.IsZero() && (o.Binder.IsZero() || o.Binder == ids.Corpus))
	if o.Root == "" && corpusPinned {
		base, berr := w.Base()
		if berr != nil {
			return berr
		}
		root, rerr := corpusbinder.FindRoot(w.Repo, base)
		if rerr != nil {
			return exit(ExitError, "%v", rerr)
		}
		w.Cfg.Root = root
		if serr := w.Cfg.Save(); serr != nil {
			return serr
		}
	}
	if err != nil {
		return exit(ExitRefused, "%v", err)
	}
	verb := "adopted the existing"
	if res.Created {
		verb = "created the"
	}
	a.printf("writer clone %s: %s %s branch on %s at %s, ledger %s\n", o.Dir, verb, w.Cfg.Branch, w.Cfg.Remote, short(res.Tip), short(res.Ledger))
	a.reportSeal(res.Seal)
	pinned := "binder " + res.Binder.String() + " pinned"
	if res.Repinned {
		pinned = "pinned binder " + res.Binder.String() + " (a grant made under another binder now reads as edited since its grant)"
	}
	if corpusPinned {
		pinned += ", corpus root " + w.Cfg.Root
	}
	a.printf("%s; entries are hashed at %s/%s unless --at names another commit\n", pinned, w.Cfg.Remote, w.Cfg.Base)
	who := w.Cfg.By
	if w.Cfg.Tool != "" {
		who = "tool " + w.Cfg.Tool
	}
	a.printf("acts are by %s, recorded and signed by %s\n", who, w.Cfg.As)
	return nil
}

// reportSeal says what sealing a ledger writ 0.2.0 made did, and warns of
// each act left unsealed.
func (a *app) reportSeal(s *ledger.Seal) {
	switch {
	case s == nil:
		return
	case s.Adopted:
		a.printf("another writer sealed the ledger first; took its ledger record\n")
		return
	}
	n := len(s.Sealed)
	a.printf("sealed the ledger: its record seals the %d record%s writ 0.2.0 made on it, which count here and on no other ledger\n", n, plural(n, "", "s"))
	for _, p := range s.Unsealed {
		a.warnf("did not seal %s: %s; it counts for nothing, and verify reports it until the recovery key sets it aside\n", p.Path, p.Detail)
	}
}

func (a *app) sync(args []string) error {
	fs := newFlags("sync", a)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	w, err := ledger.OpenWriter(a.repo)
	if err != nil {
		return err
	}
	res, err := w.Sync()
	if err != nil {
		return exit(syncExit(err), "%v", err)
	}
	a.reportSync(res)
	if !res.Pushed && res.Replayed == 0 && !res.United {
		a.printf("the ledger is in step with the forge at %s\n", short(res.Tip))
	}
	return nil
}

// syncExit is the exit code of a sync that failed: a forge whose commits
// change or remove a record is a ledger that fails verification, and anything
// else is a write writ could not make.
func syncExit(err error) int {
	var edited *ledger.EditedError
	if errors.As(err, &edited) {
		return ExitInvalid
	}
	return ExitRefused
}

func (a *app) reportSync(res ledger.SyncResult) {
	if res.Lost {
		a.warnf("the forge no longer has the ledger branch this clone last fetched; re-publishing the ledger this clone holds\n")
	}
	if res.Rewound {
		a.warnf("the forge's ledger moved backwards since this clone last fetched it; acts it lost are being restored\n")
	}
	if res.United {
		a.warnf("the forge lacked acts this clone had published; committed their union\n")
	}
	if res.Replayed > 0 {
		a.printf("re-applied %d unpublished commit%s on the forge's new tip\n", res.Replayed, plural(res.Replayed, "", "s"))
	}
	if res.Pushed {
		a.printf("pushed the ledger to the forge at %s\n", short(res.Tip))
	}
}

// record writes one act: approve and ratify grant, release retires. The act
// records the verb, so a reader shows the entry in the words it was granted
// with. A person's writer records their words and where they said them; a
// tool's writer records the tool's result and its report.
func (a *app) record(verb string, args []string) error {
	var words, source, at, result, report string
	fs := newFlags(verb, a)
	fs.StringVar(&words, "words", "", "the owner's exact words")
	fs.StringVar(&source, "source", "", "where those words were said, or where a tool's report is kept, as a stable reference")
	fs.StringVar(&result, "result", "", "a tool's writer: the tool's verdict, one line")
	fs.StringVar(&report, "report", "", "a tool's writer: the file holding the tool's full output")
	fs.StringVar(&at, "at", "", "the corpus commit (default: the base branch's tip on the forge)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	usage := fmt.Sprintf("usage: writ %s <entry> --words \"<exact words>\" --source <ref> [--at <commit>]\n"+
		"  a tool's writer: writ %s <entry> --result \"<one line>\" --report <file> --source <ref> [--at <commit>]", verb, verb)
	if len(pos) != 1 || source == "" || (words == "" && result == "" && report == "") {
		return exit(ExitError, "%s", usage)
	}

	w, err := ledger.OpenWriter(a.repo)
	if err != nil {
		return err
	}
	tool := w.Cfg.Tool != ""
	switch {
	case !tool && (result != "" || report != ""):
		return exit(ExitError, "--result and --report are a tool's; this writer records %s's acts, which carry their --words", w.Cfg.By)
	case tool && words != "":
		return exit(ExitError, "--words are a person's; this writer records the acts of tool %s, which carry its --result", w.Cfg.Tool)
	case !tool && words == "", tool && (result == "" || report == ""):
		return exit(ExitError, "%s", usage)
	}
	var digest string
	if tool {
		data, err := os.ReadFile(report)
		if err != nil {
			return exit(ExitError, "--report: %v", err)
		}
		digest = ledger.Digest(data)
	}
	trust, err := w.Cfg.Trust()
	if err != nil {
		return exit(ExitError, "%v", err)
	}
	// Read standing as the forge has it, and publish anything pending first.
	pre, err := w.Sync()
	if err != nil {
		return exit(syncExit(err), "refusing to record: the ledger could not be brought in step with the forge: %v", err)
	}
	a.reportSync(pre)

	rev := at
	if rev == "" {
		rev = "refs/remotes/" + w.Cfg.Remote + "/" + w.Cfg.Base
	}
	commit, err := w.Repo.Commit(rev)
	if err != nil {
		return exit(ExitError, "no commit %s in the writer clone", rev)
	}
	l, err := ledger.Read(w.Repo, ledger.Ref{Name: w.Cfg.Branch, Tip: pre.Tip})
	if err != nil {
		return err
	}
	// The act is stamped after every act on the ledger, those this writer's
	// rules leave out included: a gate that counts them must fold this act
	// after them. A file set aside dates nothing.
	seen := slices.Clone(l.Records)
	l.Admit(trust)
	if len(l.Problems) > 0 {
		return exit(ExitInvalid, "refusing to record onto a ledger that fails verification: %s", l.Problems[0])
	}
	seen = notDating(seen, l)
	rd := &reader{app: a, cfg: w.Cfg}
	b, err := rd.binder(l.Binder())
	if err != nil {
		return err
	}

	it, err := b.resolve(commit, pos[0])
	if err != nil {
		return exit(ExitRefused, "refusing to record: %v", err)
	}
	if it == nil && verb != act.Release {
		return exit(ExitRefused, "refusing to record: no entry %s at %s", pos[0], short(commit))
	}
	id := pos[0]
	if it != nil {
		id = it.ID
	}
	s := ledger.Of(id, it, l.For(id), b.ID)

	a1 := act.Act{
		V: act.Version, Ledger: l.ID(), Verb: verb, Entry: id, AtCommit: commit, By: w.Cfg.By, RecordedBy: w.Cfg.As,
		Words: words, Source: source,
	}
	if tool {
		a1.By, a1.Words, a1.Tool, a1.Result, a1.Report = "", "", w.Cfg.Tool, result, digest
	}
	if verb == act.Release {
		if !s.InForce() {
			return exit(ExitRefused, "refusing to record: %s has no standing in force to release (it is %s)", id, s.Word())
		}
		a1.Kind = act.Retire
	} else {
		if !it.Bound() {
			return exit(ExitRefused, "refusing to record: %s cannot be granted: %s", id, it.Unbindable)
		}
		// Another signer's grant is its own claim, not this one's: only this
		// writer's own grant in force makes a new one redundant.
		if mine := ledger.Of(id, it, ledger.By(l.For(id), w.Cfg.As), b.ID); mine.State == ledger.Granted {
			a.printf("%s is already %s at this content (%s, act %s); nothing recorded\n", id, mine.Word(), shortHash(it.Hash), short(mine.Act.ID()))
			return nil
		}
		a1.Kind, a1.Hash, a1.Binder = act.Grant, it.Hash, b.ID.String()
	}
	if a1.At, err = ledger.Stamp(now(), ledger.DatedActs(seen)); err != nil {
		return exit(ExitRefused, "refusing to record: %v", err)
	}
	if err := a1.Validate(); err != nil {
		return exit(ExitRefused, "refusing to record: %v", err)
	}
	if trust.Rules != nil {
		if why := trust.Rules.Admit(a1); why != "" {
			return exit(ExitRefused, "refusing to record an act that would not count: %s", why)
		}
	}

	rec, err := sign(w.Cfg, a1, trust)
	if err != nil {
		return exit(ExitRefused, "refusing to record: %v", err)
	}
	added, err := w.Append(rec)
	if err != nil {
		return err
	}
	if !added {
		a.printf("act %s is already on the ledger; nothing recorded\n", short(rec.ID()))
		return nil
	}
	res, err := w.Sync()
	if err != nil {
		return exit(ExitRefused, "recorded act %s in the writer clone, and it is not on the forge: %v. Run writ sync", short(rec.ID()), err)
	}
	a.reportSync(ledger.SyncResult{Lost: res.Lost, Rewound: res.Rewound, United: res.United, Replayed: res.Replayed})

	word := ledger.Participle(verb)
	if a1.Kind == act.Retire {
		word = "released"
	}
	what := a1.Hash
	if what == "" {
		what = "all standing"
	}
	a.printf("%s %s at %s (%s)\nact %s, published to %s/%s at %s\n",
		word, id, short(commit), what, rec.ID(), w.Cfg.Remote, w.Cfg.Branch, short(res.Tip))
	return nil
}

// sign signs an act with the configured key, which verifies the signature,
// and checks the result before anything is committed: the key must be listed
// when the writer has a signer list, and the act one its signer rules count
// when it has those.
func sign(cfg *ledger.Config, a act.Act, trust ledger.Trust) (act.Record, error) {
	k, err := cfg.SigningKey()
	if err != nil {
		return act.Record{}, err
	}
	s, err := ledger.Sign(k, act.Namespace, a.Canonical())
	if err != nil {
		return act.Record{}, err
	}
	rec := act.Record{Act: a, Sig: s}
	why, err := trust.Act(rec)
	if err != nil {
		return act.Record{}, fmt.Errorf("the new act does not verify: %w", err)
	}
	if why != "" {
		return act.Record{}, fmt.Errorf("the new act would not count: %s", why)
	}
	return rec, nil
}

// notDating drops from recs the acts that date nothing: those the ledger's
// set-asides take out, and those from another ledger, which count on no gate
// of this one.
func notDating(recs []act.Record, l *ledger.Ledger) []act.Record {
	return slices.DeleteFunc(recs, func(r act.Record) bool {
		return slices.ContainsFunc(l.SetAside, func(s ledger.SetAside) bool { return s.Path == r.Act.Path() }) ||
			slices.ContainsFunc(l.LeftOut, func(o ledger.LeftOut) bool { return o.Foreign && o.Path == r.Act.Path() })
	})
}
