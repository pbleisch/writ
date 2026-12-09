package ledger

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/gitx"
	"github.com/pbleisch/writ/internal/ids"
	"github.com/pbleisch/writ/internal/rules"
	"github.com/pbleisch/writ/internal/sig"
	"github.com/pbleisch/writ/internal/signers"
)

// readme is the one non-act file on a ledger branch.
const readme = `# writ ledger

This branch is managed by writ. It holds the owner's acts of authority over the
corpus on this repository's other branches: one signed JSON file per act,
under acts/<year>/<id>.json, where the id is the SHA-256 of the signed act.

Nothing here is edited by hand. Acts are only ever added, each by the writer
clone configured for its signer, and every act is signed by writ under the
namespace writ-act@v1. pins/ names the binder that computes binding hashes,
signed the same way; the latest pin is in force. ledger.json gives this ledger
its id, which every act, pin and set-aside here names, so a record copied from
another ledger counts for nothing here. Read standing with: writ status
`

// InitOptions are writ init's inputs.
type InitOptions struct {
	Corpus string // the corpus repository's URL
	Dir    string // where the writer clone goes, or an existing clone of Corpus
	Key    string
	As     string
	// By is the person whose acts the writer records; Tool, in its place,
	// makes a tool's writer.
	By      string
	Tool    string
	Branch  string
	Remote  string
	Base    string
	Root    string
	Signers string
	// Rules are signer rules the writer's own acts must pass, and the rules
	// it reads the ledger by. They need Signers.
	Rules string
	// PushKey, when set, is the SSH key the writer clone fetches and pushes
	// with (core.sshCommand), such as a deploy key on the branch's allowlist.
	// That ssh ignores ssh config files and agent identities.
	PushKey string
	// Binder is the binder to pin. Zero keeps an existing ledger's pin, and
	// pins corpus@1 on a new one. The caller has already checked readers can
	// open it.
	Binder ids.Binder
	// Now is the clock the pin is stamped with; nil is time.Now.
	Now func() time.Time
}

// InitResult says what init found and did.
type InitResult struct {
	Writer *Writer
	// Created is set when the ledger branch did not exist on the forge and
	// init created and pushed it.
	Created bool
	Tip     string
	// Binder is the binder the ledger pins now, and Repinned is set when init
	// added a pin for it.
	Binder   ids.Binder
	Repinned bool
	// Ledger is the ledger's id, as its ledger record names it.
	Ledger string
	// Seal is set when init sealed a ledger writ 0.2.0 made.
	Seal *Seal
}

// Seal says what sealing a ledger writ 0.2.0 made did.
type Seal struct {
	// Sealed are the records already on the ledger that its new ledger record
	// seals, so they count here and on no other ledger.
	Sealed []string
	// Unsealed are the acts it refused to seal, and why: each counts for
	// nothing from now on, and verify reports it until it is set aside.
	Unsealed []Problem
	// Adopted is set when another writer sealed the ledger first, and init
	// took its ledger record in place of its own.
	Adopted bool
}

// Init makes the writer clone, checks the signing key signs and verifies,
// adopts or creates the ledger branch, and records the configuration in the
// clone's git directory. It writes nothing into the corpus's own branches.
func Init(o InitOptions) (*InitResult, error) {
	for name, v := range map[string]string{"--corpus": o.Corpus, "--dir": o.Dir, "--key": o.Key, "--as": o.As} {
		if v == "" {
			return nil, fmt.Errorf("writ init needs %s", name)
		}
	}
	switch {
	case o.By == "" && o.Tool == "":
		return nil, errors.New("writ init needs --by, the person whose acts these are, or --tool for a tool's writer")
	case o.By != "" && o.Tool != "":
		return nil, errors.New("--by and --tool: a writer records a person's acts or a tool's, never both")
	case o.Tool != "" && !o.Binder.IsZero():
		return nil, errors.New("--binder: a tool's writer never pins a binder; the ledger's pin is a person's writer's")
	case o.Rules != "" && o.Signers == "":
		return nil, errors.New("--rules needs --signers: only the signer list says which key is which signer")
	case o.Tool != "" && o.Rules == "":
		return nil, errors.New("a tool's writer needs --signers and --rules: only signer rules say who is a tool, and a reader without them refuses every tool's act")
	}
	probe := act.Act{V: act.Version, Ledger: strings.Repeat("0", 64), Kind: act.Retire, Verb: act.Release, Entry: "x:y", AtCommit: "0000000000000000000000000000000000000000",
		At: "2000-01-01T00:00:00Z", By: o.By, RecordedBy: o.As, Words: "w", Source: "s"}
	if o.Tool != "" {
		probe.By, probe.Words, probe.Tool, probe.Result, probe.Report = "", "", o.Tool, "r", "sha256:"+strings.Repeat("0", 64)
	}
	if err := probe.Validate(); err != nil {
		return nil, fmt.Errorf("--as, --by or --tool: %w", err)
	}

	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, err
	}
	key, err := filepath.Abs(o.Key)
	if err != nil {
		return nil, err
	}
	signer, err := SigningKey(key)
	if errors.Is(err, ErrOpenSSHKey) {
		return nil, fmt.Errorf("--key %s: %w --alg %s", o.Key, ErrOpenSSHKey, sig.MLDSA65)
	}
	if err != nil {
		return nil, fmt.Errorf("--key: %w", err)
	}
	// The probe signs as every record will be signed, and Sign verifies it
	// against the key the signer holds: a key that cannot sign, such as one
	// of a retired-only algorithm, makes no writer.
	if _, err := Sign(signer, act.Namespace, []byte("writ init probe")); err != nil {
		return nil, fmt.Errorf("--key %s: %w", o.Key, err)
	}
	pub := signer.Public()
	signerList, rulesFile := "", ""
	var trust Trust
	if o.Signers != "" {
		if signerList, err = filepath.Abs(o.Signers); err != nil {
			return nil, err
		}
		if trust.Signers, err = signers.LoadSigners(signerList); err != nil {
			return nil, err
		}
		if !trust.Signers.Lists(pub, o.As) {
			return nil, fmt.Errorf("%s does not list key %s for %s", o.Signers, pub.Fingerprint(), o.As)
		}
		if r := trust.Signers.Retired(pub); r != nil {
			return nil, fmt.Errorf("%s retires key %s (its record set is %s), so nothing it signs from now on would count; make the writer with a key the list has not retired", o.Signers, pub.Fingerprint(), r.File)
		}
	}
	if o.Rules != "" {
		if rulesFile, err = filepath.Abs(o.Rules); err != nil {
			return nil, err
		}
		if trust.Rules, err = rules.Load(rulesFile); err != nil {
			return nil, err
		}
		if err := trust.Check(); err != nil {
			return nil, err
		}
		switch {
		case !trust.Rules.Names(o.As):
			return nil, fmt.Errorf("%s gives %s no kind to sign, so nothing this writer records would count", o.Rules, o.As)
		case o.Tool != "" && !trust.Rules.IsTool(o.As):
			return nil, fmt.Errorf("%s does not declare %s a tool, so a tool's acts recorded by it would not count", o.Rules, o.As)
		case o.Tool == "" && trust.Rules.IsTool(o.As):
			return nil, fmt.Errorf("%s declares %s a tool: init its writer with --tool", o.Rules, o.As)
		}
	}

	r := gitx.Repo{Dir: dir}
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
			return nil, err
		}
		args := []string{"clone", "--quiet", "--no-checkout", "--origin", o.Remote}
		if o.PushKey != "" {
			args = append(args, "--config", "core.sshCommand="+sshCommand(o.PushKey))
		}
		if _, err := (gitx.Repo{Dir: filepath.Dir(dir)}).Run(append(args, o.Corpus, dir)...); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		url, err := r.Run("remote", "get-url", o.Remote)
		if err != nil || url != o.Corpus {
			return nil, refused("%s exists and is not a clone of %s with remote %s", dir, o.Corpus, o.Remote)
		}
		if o.PushKey != "" {
			if _, err := r.Run("config", "core.sshCommand", sshCommand(o.PushKey)); err != nil {
				return nil, err
			}
		}
	}

	common, err := r.CommonDir()
	if err != nil {
		return nil, err
	}
	gitDir, err := r.GitDir()
	if err != nil {
		return nil, err
	}
	if gitDir != common {
		return nil, refused("%s is a linked worktree; a writer clone must be a clone of its own", dir)
	}

	cfg := &Config{
		Version: 1, Corpus: o.Corpus, Clone: common, Remote: o.Remote, Branch: o.Branch,
		Base: o.Base, Root: o.Root, Key: key, As: o.As, By: o.By, Tool: o.Tool, Signers: signerList, Rules: rulesFile,
	}
	w := &Writer{Repo: r, Cfg: cfg}
	w.Repo.Env = append(w.Repo.Env, identity(cfg.As)...)

	if err := w.Fetch(); err != nil {
		return nil, err
	}
	if _, err := r.Commit(w.trackingBase()); err != nil {
		return nil, fmt.Errorf("the corpus has no %s branch on %s", o.Base, o.Remote)
	}
	res := &InitResult{Writer: w}
	local, err := w.Local()
	if err != nil {
		return nil, err
	}
	remote, err := r.RefCommit(w.trackingRef())
	if err != nil {
		return nil, err
	}
	if local == "" && remote == "" && o.Tool != "" {
		return nil, refused("there is no %s branch on %s: a tool's writer adopts a ledger, and a person's writer starts it", o.Branch, o.Remote)
	}
	if local == "" && remote == "" {
		want := o.Binder
		if want.IsZero() {
			want = ids.Corpus
		}
		at, _ := Stamp(clock(o.Now), nil) // a new ledger: nothing to stamp after
		self, err := SignLedger(cfg, act.Ledger{V: act.LedgerVersion, ID: act.NewLedgerID(), At: at, RecordedBy: cfg.As}, trust)
		if err != nil {
			return nil, err
		}
		pin, err := SignPin(cfg, act.Pin{V: act.PinVersion, Ledger: self.Ledger.ID, Binder: want.String(), At: at, RecordedBy: cfg.As}, trust)
		if err != nil {
			return nil, err
		}
		files := map[string]string{}
		for path, data := range map[string][]byte{ReadmePath: []byte(readme), act.LedgerPath: self.File(), pin.Pin.Path(): pin.File()} {
			if files[path], err = r.RunInput(data, "hash-object", "-w", "--stdin"); err != nil {
				return nil, err
			}
		}
		root, err := w.commit("", nil, files, "start the writ ledger\n\nledger "+self.Ledger.ID+"\npin binder "+want.String()+"\n")
		if err != nil {
			return nil, err
		}
		if _, err := r.Run("update-ref", w.localRef(), root, ""); err != nil {
			return nil, err
		}
		res.Created = true
	}
	if err := cfg.Save(); err != nil {
		return nil, err
	}
	sync, err := w.Sync()
	if err != nil {
		return res, fmt.Errorf("the writer clone is made, and the ledger is not on the forge yet: %w", err)
	}
	res.Tip = sync.Tip

	l, err := Read(r, Ref{Name: cfg.Branch, Tip: sync.Tip})
	if err != nil {
		return res, err
	}
	if !slices.ContainsFunc(l.Files, func(f gitx.TreeFile) bool { return f.Path == act.LedgerPath }) {
		if o.Tool != "" {
			return nil, refused("the ledger has no ledger record yet: writ 0.2.0 made it, and a person's writer seals it by running writ init again; make this tool's writer after that")
		}
		if res.Seal, err = w.seal(l, trust, clock(o.Now)); err != nil {
			return res, err
		}
		if l, err = Read(r, Ref{Name: cfg.Branch, Tip: w.localTip()}); err != nil {
			return res, err
		}
	}
	// A new pin is stamped after every pin on the ledger, those these rules
	// leave out included: a gate that counts another pin must see this one
	// as the later. A pin set aside, or one from another ledger, dates
	// nothing.
	seen := slices.Clone(l.Pins)
	l.Admit(trust)
	seen = slices.DeleteFunc(seen, func(p act.PinRecord) bool {
		return slices.ContainsFunc(l.SetAside, func(s SetAside) bool { return s.Path == p.Pin.Path() }) ||
			slices.ContainsFunc(l.LeftOut, func(o LeftOut) bool { return o.Foreign && o.Path == p.Pin.Path() })
	})
	if len(seen) > 0 && len(l.Pins) == 0 {
		// A pin that fails verification is the cause whether or not there
		// are rules; only a pin the rules leave out is theirs.
		for _, p := range l.Problems {
			if pinPath.MatchString(p.Path) {
				return nil, refused("no pin on the ledger verifies here, so its binder is unknown: %s", p)
			}
		}
		return nil, refused("the signer rules leave out every pin on the ledger, so its binder is unknown here; name who may pin on a pin line")
	}
	if l.ID() == "" {
		for _, p := range l.Problems {
			if p.Path == act.LedgerPath {
				return nil, refused("the ledger record does not count here, so which ledger this is is unknown: %s", p)
			}
		}
	}
	res.Ledger = l.ID()
	res.Binder = l.Binder()
	if o.Binder.IsZero() || o.Binder == res.Binder {
		return res, nil
	}
	at, err := Stamp(clock(o.Now), DatedPins(seen))
	if err != nil {
		return res, refused("refusing to pin: %v", err)
	}
	pin, err := SignPin(cfg, act.Pin{V: act.PinVersion, Ledger: l.ID(), Binder: o.Binder.String(), At: at, RecordedBy: cfg.As}, trust)
	if err != nil {
		return res, err
	}
	if _, err := w.AppendPin(pin); err != nil {
		return res, err
	}
	if sync, err = w.Sync(); err != nil {
		return res, fmt.Errorf("pinned binder %s in the writer clone, and the pin is not on the forge yet: %w", o.Binder, err)
	}
	res.Tip, res.Binder, res.Repinned = sync.Tip, o.Binder, true
	return res, nil
}

// clock reads now, or the system clock when now is nil.
func clock(now func() time.Time) time.Time {
	if now == nil {
		return time.Now()
	}
	return now()
}

// SignPin signs a pin with the configured key, which verifies the signature,
// and checks the result against the signer list and rules when there are any,
// before anything is committed.
func SignPin(cfg *Config, p act.Pin, trust Trust) (act.PinRecord, error) {
	if err := p.Validate(); err != nil {
		return act.PinRecord{}, err
	}
	k, err := cfg.SigningKey()
	if err != nil {
		return act.PinRecord{}, err
	}
	s, err := Sign(k, act.Namespace, p.Canonical())
	if err != nil {
		return act.PinRecord{}, err
	}
	rec := act.PinRecord{Pin: p, Sig: s}
	why, err := trust.Pin(rec)
	if err != nil {
		return act.PinRecord{}, fmt.Errorf("the new pin does not verify: %w", err)
	}
	if why != "" {
		return act.PinRecord{}, fmt.Errorf("the new pin would not count: %s", why)
	}
	return rec, nil
}

// SignLedger signs a ledger record with the configured key, as SignPin signs
// a pin.
func SignLedger(cfg *Config, l act.Ledger, trust Trust) (act.LedgerRecord, error) {
	if err := l.Validate(); err != nil {
		return act.LedgerRecord{}, err
	}
	k, err := cfg.SigningKey()
	if err != nil {
		return act.LedgerRecord{}, err
	}
	s, err := Sign(k, act.Namespace, l.Canonical())
	if err != nil {
		return act.LedgerRecord{}, err
	}
	rec := act.LedgerRecord{Ledger: l, Sig: s}
	why, err := trust.LedgerRecord(rec)
	if err != nil {
		return act.LedgerRecord{}, fmt.Errorf("the new ledger record does not verify: %w", err)
	}
	if why != "" {
		return act.LedgerRecord{}, fmt.Errorf("the new ledger record would not count: %s", why)
	}
	return rec, nil
}

// seal gives a ledger writ 0.2.0 made its ledger record: a new id, and the
// path of every record already on the tip, read as Read returns them. Those
// records name no ledger, and from now on count here only because the record
// seals them, and on no other ledger. An act whose at_commit is not a commit
// of this corpus, in this clone or on its forge, was not recorded on this
// corpus's ledger, so it is left unsealed and counts for nothing; a pin or
// set-aside has no commit to tell by. If another writer seals the ledger
// first, its record is taken in place of this one.
func (w *Writer) seal(l *Ledger, trust Trust, now time.Time) (*Seal, error) {
	res := &Seal{}
	var sealed []string
	for _, rec := range l.Records {
		a := rec.Act
		switch {
		case a.Bound():
		case !w.holdsCommit(a.AtCommit):
			res.Unsealed = append(res.Unsealed, Problem{Path: a.Path(), Detail: fmt.Sprintf(
				"its at_commit %s is not a commit of this corpus, so it was not recorded on this ledger", short(a.AtCommit))})
		default:
			sealed = append(sealed, a.Path())
		}
	}
	for _, p := range l.Pins {
		if !p.Pin.Bound() {
			sealed = append(sealed, p.Pin.Path())
		}
	}
	for _, a := range l.Asides {
		if !a.Aside.Bound() {
			sealed = append(sealed, a.Aside.Path())
		}
	}
	slices.Sort(sealed)
	at, _ := Stamp(now, nil) // a ledger record orders nothing
	rec, err := SignLedger(w.Cfg, act.Ledger{V: act.LedgerVersion, ID: act.NewLedgerID(), At: at, RecordedBy: w.Cfg.As, Sealed: sealed}, trust)
	if err != nil {
		return nil, err
	}
	res.Sealed = sealed
	before := w.localTip()
	msg := fmt.Sprintf("seal the writ ledger\n\nledger %s\nsealed %d record%s made before records named their ledger\nrecorded by %s\n",
		rec.Ledger.ID, len(sealed), plural(len(sealed)), rec.Ledger.RecordedBy)
	if _, err := w.appendFile(act.LedgerPath, rec.File(), msg); err != nil {
		return nil, err
	}
	if _, err := w.Sync(); err != nil {
		// Another writer may have sealed the ledger first: then its record
		// is the ledger's, and this one, unpublished, is dropped.
		notYet := fmt.Errorf("sealed the ledger in the writer clone, and the seal is not on the forge yet: %w", err)
		if w.Fetch() != nil {
			return nil, notYet
		}
		remote, rerr := w.Repo.RefCommit(w.trackingRef())
		if rerr != nil || remote == "" {
			return nil, notYet
		}
		if theirs, ferr := File(w.Repo, remote, act.LedgerPath); ferr != nil || theirs == nil {
			return nil, notYet
		}
		if _, err := w.Repo.Run("update-ref", w.localRef(), before, w.localTip()); err != nil {
			return nil, err
		}
		if _, err := w.Sync(); err != nil {
			return nil, fmt.Errorf("another writer sealed the ledger, and this clone could not take its ledger record: %w", err)
		}
		return &Seal{Adopted: true}, nil
	}
	return res, nil
}

// holdsCommit reports whether commit is a commit of this corpus: in the
// clone, or on the forge, which is asked for it by id. An act recorded at a
// pull request's head that this clone never fetched is still on the forge.
func (w *Writer) holdsCommit(commit string) bool {
	if w.Repo.HasCommit(commit) {
		return true
	}
	_, _ = w.Repo.Run("fetch", "--quiet", "--no-tags", "--no-write-fetch-head", w.Cfg.Remote, commit)
	return w.Repo.HasCommit(commit)
}

// localTip is the local ledger tip, or "" when it cannot be read.
func (w *Writer) localTip() string {
	tip, _ := w.Local()
	return tip
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// Trust loads the signer list and the signer rules the writer is configured
// with.
func (c *Config) Trust() (Trust, error) {
	var t Trust
	var err error
	if c.Signers != "" {
		if t.Signers, err = signers.LoadSigners(c.Signers); err != nil {
			return t, fmt.Errorf("signer list: %w", err)
		}
	}
	if c.Rules != "" {
		if t.Rules, err = rules.Load(c.Rules); err != nil {
			return t, fmt.Errorf("signer rules: %w", err)
		}
	}
	return t, t.Check()
}

func (w *Writer) trackingBase() string {
	return "refs/remotes/" + w.Cfg.Remote + "/" + w.Cfg.Base
}

// Base resolves the corpus branch's forge tip, as last fetched.
func (w *Writer) Base() (string, error) { return w.Repo.Commit(w.trackingBase()) }

// sshCommand is the ssh git runs to fetch and push with key alone: no ssh
// config file (whose IdentityFile entries would add identities) and no agent.
func sshCommand(key string) string {
	abs, err := filepath.Abs(key)
	if err != nil {
		abs = key
	}
	return "ssh -F /dev/null -o IdentitiesOnly=yes -o IdentityAgent=none -i '" + strings.ReplaceAll(abs, "'", `'\''`) + "'"
}
