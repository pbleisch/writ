// Package cli is writ's command line.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/pbleisch/writ/internal/binder"
	"github.com/pbleisch/writ/internal/corpusbinder"
	"github.com/pbleisch/writ/internal/gitx"
	"github.com/pbleisch/writ/internal/ids"
	"github.com/pbleisch/writ/internal/ledger"
	"github.com/pbleisch/writ/internal/rules"
	"github.com/pbleisch/writ/internal/signers"
)

// Exit codes. A missing ledger is never 0.
const (
	ExitOK = 0
	// ExitRevised: status found something granted that was edited since.
	ExitRevised = 1
	// ExitError: bad usage, or writ could not read what it needed.
	ExitError = 2
	// ExitNoLedger: the ledger branch is not in this repository.
	ExitNoLedger = 3
	// ExitInvalid: the ledger fails verification: a malformed act, a bad or
	// unlisted signature, an edited history, a rewind, or words missing from
	// their source.
	ExitInvalid = 4
	// ExitRefused: a write writ will not make, such as recording outside the
	// writer clone, granting an entry nothing binds, or an act it could not
	// publish.
	ExitRefused = 5
	// ExitNotGranted: check found no grant in force for the entry as it is.
	ExitNotGranted = 10
)

const usage = `writ records the owner's acts of authority on a git corpus, signed, on a
protected branch, and says what has standing.

Usage: writ [-C <repo>] <command> [flags]

Writer (only in the clone writ init made for its signer):
  init      --corpus <url> --dir <path> --key <key> --as <principal>
            (--by <person> | --tool "<name> <version>")
            [--binder <name>@<version>] [--branch writ] [--remote origin]
            [--base main] [--root <dir>] [--signers <file>] [--rules <file>]
            [--push-key <key>]
            on a ledger writ 0.2.0 made, a person's writer also seals the
            records already on it, so they count on this ledger alone
  approve   <entry> --words "<exact words>" --source <ref> [--at <commit>]
  ratify    <entry> --words "<exact words>" --source <ref> [--at <commit>]
  release   <entry> --words "<exact words>" --source <ref> [--at <commit>]
            a tool's writer: --result "<one line>" --report <file>
            --source <ref>, in place of --words
  set-aside <act id or path> --words "<exact words>" --source <ref>
            ends one of this signer's own grants, leaving every other
            grant on the entry; a tool's writer: --result, --report
  recover set-aside <path or id> --key <recovery key> --by <person>
            --words "<exact words>" --source <ref> [--as <principal>]
            takes any file but a counted pin or set-aside out of every
            answer, signed with the recovery key
  sync

Readers (any clone that has the ledger branch):
  status    [--at <commit>] [--signers <file> [--rules <file>]] [--json]
            [--witness <file>]
  check     <entry> [--by <principal>]... [<entry> [--by <principal>]...]...
            --at <commit> --signers <file> [--rules <file>] [--witness <file>]
  verify    --signers <file> [--rules <file>] [--since <commit>]
            [--sources <dir>]
            [--witness <file> [--update-witness] | --seed-witness <file>]
  why       <entry> [--at <commit>] [--signers <file> [--rules <file>]]
  hash      <entry> [--at <commit>]

Key retirement (whoever keeps the gate's signer list):
  retire-key --key <public key> --signers <file> [--rules <file>]
            [--since <commit>] [--witness <file>] [--out <file>]
            lists every record the key signed, at a ledger tip that
            verifies: the record set a signer-list line names with
            retired="<file>", so the key counts only for those

Keys (the person's or the operator's, never an agent's):
  keygen    --alg <algorithm> --out <file>
            writes a private key, mode 0600, and <file>.pub, and prints its
            fingerprint and a signer-list line; --alg: ml-dsa-65 for a
            writer, slh-dsa-sha2-128s for a recovery key. Never replaces a file
  keygen    --public <private key>
            prints the key's public key line again

Binders (what computes an entry's binding hash; the ledger pins one):
  binder test [--binder <name>@<version>] [--at <commit>] [--vectors <dir>]
  binder corpus describe | list <git-dir> <commit>
              | bind <git-dir> <commit> <id>
            the built-in corpus@1, through the protocol an external binder
            speaks

Reader flags: --branch writ, --remote origin, --ledger <rev> (read this
revision as the ledger), --root <dir> (corpus@1 only: the corpus root, found
from <dir>/_schema otherwise). --rules <file>: the gate's signer rules, whose
acts count on which kinds; an act outside them is left out, and verify
reports it. A signer-list line with retired="<file>" retires its key: it
counts only for the records that file, kept beside the list, names; any other
is left out, and a named record missing from the ledger fails verification.
--witness <file>: the gate's file witness, one "<blob> <path>" line
for each file of the last ledger tip it accepted; a tip that lacks one of
them, or holds other bytes at one, fails verification. It needs only the tip,
so it works from a depth 1 fetch. verify --update-witness rewrites it from a
tip that verified; verify --seed-witness <file> starts one, and refuses a file
that exists. A missing or unreadable witness is an error, never a fresh start.

For a script or agent driving writ:
  agent     prints writ's instructions for it, as plain text

Exit codes: 0 ok; 1 something granted was edited since; 2 error; 3 no ledger;
4 ledger fails verification, or binder test failed; 5 write refused;
10 check found no grant in force.
`

// Run runs writ and returns its exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	dir := "."
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch {
		case args[0] == "-C" && len(args) > 1:
			dir, args = args[1], args[2:]
		case args[0] == "-h" || args[0] == "--help" || args[0] == "-help":
			_, _ = fmt.Fprint(stdout, usage)
			return ExitOK
		default:
			_, _ = fmt.Fprintf(stderr, "writ: unknown flag %s\n\n%s", args[0], usage)
			return ExitError
		}
	}
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return ExitError
	}
	app := &app{repo: gitx.Repo{Dir: dir}, out: stdout, err: stderr}
	cmds := map[string]func([]string) error{
		"init":       app.init,
		"approve":    func(a []string) error { return app.record("approve", a) },
		"ratify":     func(a []string) error { return app.record("ratify", a) },
		"release":    func(a []string) error { return app.record("release", a) },
		"sync":       app.sync,
		"set-aside":  app.setAsideOwn,
		"recover":    app.recoverSetAside,
		"status":     app.status,
		"check":      app.check,
		"verify":     app.verify,
		"why":        app.why,
		"hash":       app.hash,
		"retire-key": app.retireKey,
		"keygen":     app.keygen,
		"agent":      app.agent,
		"binder":     app.binder,
		"help":       func([]string) error { _, _ = fmt.Fprint(stdout, usage); return nil },
	}
	cmd, ok := cmds[args[0]]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "writ: unknown command %q\n\n%s", args[0], usage)
		return ExitError
	}
	err := cmd(args[1:])
	if err == nil {
		return ExitOK
	}
	var ex *exitError
	if errors.As(err, &ex) {
		if ex.msg != "" {
			_, _ = fmt.Fprintln(stderr, "writ: "+ex.msg)
		}
		return ex.code
	}
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK
	}
	_, _ = fmt.Fprintln(stderr, "writ: "+err.Error())
	return exitFor(err)
}

// exitError carries an exit code, with or without a message for stderr.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

func exit(code int, format string, args ...any) error {
	return &exitError{code: code, msg: fmt.Sprintf(format, args...)}
}

// quiet exits with a code and nothing more on stderr: the output said it.
func quiet(code int) error { return &exitError{code: code} }

func exitFor(err error) int {
	var refused *ledger.RefusedError
	var conflict *ledger.ConflictError
	switch {
	case errors.Is(err, ledger.ErrNoLedger):
		return ExitNoLedger
	case errors.As(err, &refused):
		return ExitRefused
	case errors.As(err, &conflict):
		return ExitInvalid
	}
	return ExitError
}

type app struct {
	repo gitx.Repo
	out  io.Writer
	err  io.Writer
}

func (a *app) printf(format string, args ...any) { _, _ = fmt.Fprintf(a.out, format, args...) }
func (a *app) warnf(format string, args ...any)  { _, _ = fmt.Fprintf(a.err, "writ: "+format, args...) }

// parse parses flags that may come before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, exit(ExitError, "%v", err)
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func newFlags(name string, a *app) *flag.FlagSet {
	fs := flag.NewFlagSet("writ "+name, flag.ContinueOnError)
	fs.SetOutput(a.err)
	return fs
}

// readerOpts are the flags every reader shares.
type readerOpts struct {
	branch, remote, ledgerRev, root, at, signers, rules string
	// witness is the gate's file witness: every file of the last ledger tip
	// it accepted.
	witness string
}

// registerWitness registers --witness.
func (o *readerOpts) registerWitness(fs *flag.FlagSet) {
	fs.StringVar(&o.witness, "witness", "", "the gate's file witness: a tip that lacks a file it lists, or holds other bytes at one, fails verification")
}

// registerTrust registers --signers and --rules.
func (o *readerOpts) registerTrust(fs *flag.FlagSet, signers string) {
	fs.StringVar(&o.signers, "signers", "", signers)
	fs.StringVar(&o.rules, "rules", "", "the gate's signer rules: whose acts count, on which kinds (needs --signers)")
}

func (o *readerOpts) register(fs *flag.FlagSet, withAt bool) {
	fs.StringVar(&o.branch, "branch", "", "the ledger branch (default writ)")
	fs.StringVar(&o.remote, "remote", "", "the remote whose tracking branch is read (default origin)")
	fs.StringVar(&o.ledgerRev, "ledger", "", "read this revision as the ledger")
	fs.StringVar(&o.root, "root", "", "corpus@1 only: the corpus root in the repository (found from <dir>/_schema otherwise)")
	if withAt {
		fs.StringVar(&o.at, "at", "", "the commit to read (default HEAD, or the forge's base tip in the writer clone)")
	}
}

// reader is a resolved reading context.
type reader struct {
	app  *app
	opts readerOpts
	cfg  *ledger.Config
}

func (a *app) reader(o readerOpts) (*reader, error) {
	cfg, err := ledger.LoadConfig(a.repo)
	if err != nil {
		return nil, err
	}
	rd := &reader{app: a, opts: o, cfg: cfg}
	if rd.opts.branch == "" {
		rd.opts.branch = ledger.DefaultBranch
		if cfg != nil {
			rd.opts.branch = cfg.Branch
		}
	}
	if rd.opts.remote == "" {
		rd.opts.remote = "origin"
		if cfg != nil {
			rd.opts.remote = cfg.Remote
		}
	}
	if rd.opts.signers == "" && cfg != nil {
		rd.opts.signers = cfg.Signers
		if rd.opts.rules == "" {
			rd.opts.rules = cfg.Rules
		}
	}
	return rd, nil
}

// commit resolves the commit to read.
func (rd *reader) commit() (string, error) {
	rev := rd.opts.at
	if rev == "" {
		rev = "HEAD"
		if rd.cfg != nil {
			rev = "refs/remotes/" + rd.cfg.Remote + "/" + rd.cfg.Base
		}
	}
	id, err := rd.app.repo.Commit(rev)
	if err != nil {
		return "", exit(ExitError, "no commit %s here", rev)
	}
	return id, nil
}

// binder opens the binder a pin names. --root is the corpus binder's one
// option; the writer clone's configured root applies when no --root is given.
func (rd *reader) binder(pin ids.Binder) (*binderOpen, error) {
	root := rd.opts.root
	if pin.Name != corpusbinder.Name {
		if root != "" {
			return nil, exit(ExitError, "--root is an option of the corpus binder, and the ledger pins %s", pin)
		}
	} else if root == "" && rd.cfg != nil {
		// Empty when the clone was made for another binder: found at each commit.
		root = rd.cfg.Root
	}
	b, err := binder.Open(pin, builtins(root))
	if err != nil {
		return nil, exit(ExitError, "%v", err)
	}
	gitDir, err := rd.app.repo.CommonDir()
	if err != nil {
		return nil, err
	}
	return &binderOpen{Pinned: b, gitDir: gitDir}, nil
}

// builtins are the binders compiled into writ.
func builtins(root string) binder.Builtins {
	return binder.Builtins{corpusbinder.Name: &corpusbinder.Binder{Root: root}}
}

// binderOpen is an opened binder and the git directory it reads.
type binderOpen struct {
	*binder.Pinned
	gitDir string
}

func (b *binderOpen) list(commit string) (*binder.Listing, error) {
	l, err := b.List(b.gitDir, commit)
	if err != nil {
		return nil, exit(ExitError, "%v", err)
	}
	return l, nil
}

// resolve answers for what a person typed. It returns nil and no error when
// the binder holds no such entry.
func (b *binderOpen) resolve(commit, ref string) (*binder.Item, error) {
	it, err := b.Resolve(b.gitDir, commit, ref)
	if errors.Is(err, binder.ErrNoEntry) {
		return nil, nil
	}
	if err != nil {
		return nil, exit(ExitError, "%v", err)
	}
	return it, nil
}

// ledger reads the ledger and sorts it by the reader's trust: the signer
// list when there is one, and the signer rules when there are any.
func (rd *reader) ledger() (*ledger.Ledger, ledger.Trust, error) {
	trust, err := rd.trust()
	if err != nil {
		return nil, trust, err
	}
	var witness ledger.FileWitness
	if rd.opts.witness != "" {
		if witness, err = ledger.ReadFileWitness(rd.opts.witness); err != nil {
			return nil, trust, exit(ExitError, "file witness: %v. A gate starts one only deliberately, with writ verify --seed-witness from a tip it trusts", err)
		}
	}
	ref, err := ledger.Resolve(rd.app.repo, rd.opts.branch, rd.opts.remote, rd.opts.ledgerRev)
	if err != nil {
		return nil, trust, err
	}
	l, err := ledger.Read(rd.app.repo, ref)
	if err != nil {
		return nil, trust, err
	}
	l.Admit(trust)
	if witness != nil {
		l.Problems = append(l.Problems, witness.Check(l.Files)...)
	}
	return l, trust, nil
}

func (rd *reader) trust() (ledger.Trust, error) {
	var t ledger.Trust
	var err error
	if rd.opts.signers != "" {
		if t.Signers, err = signers.LoadSigners(rd.opts.signers); err != nil {
			return t, exit(ExitError, "signer list: %v", err)
		}
	}
	if rd.opts.rules != "" {
		if t.Rules, err = rules.Load(rd.opts.rules); err != nil {
			return t, exit(ExitError, "signer rules: %v", err)
		}
	}
	if err := t.Check(); err != nil {
		return t, exit(ExitError, "%v", err)
	}
	return t, nil
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// shortHash abbreviates a binding hash for a table. Acts always carry the
// whole digest.
func shortHash(h string) string {
	algo, digest, ok := strings.Cut(h, ":")
	if !ok || len(digest) <= 12 {
		return h
	}
	return algo + ":" + digest[:12]
}

// Main is the binary's entry point.
func Main() {
	os.Exit(Run(os.Args[1:], os.Stdout, os.Stderr))
}
