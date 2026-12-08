package cli

import (
	"errors"
	"os"

	"github.com/pbleisch/writ/internal/binder"
	"github.com/pbleisch/writ/internal/corpusbinder"
	"github.com/pbleisch/writ/internal/ids"
	"github.com/pbleisch/writ/internal/ledger"
)

// binder runs `writ binder corpus ...` (the built-in binder through the
// protocol) and `writ binder test` (conformance).
func (a *app) binder(args []string) error {
	if len(args) == 0 {
		return exit(ExitError, "usage: writ binder test [flags] | writ binder corpus describe|list|bind ...")
	}
	switch args[0] {
	case corpusbinder.Name:
		return a.corpusBinder(args[1:])
	case "test":
		return a.binderTest(args[1:])
	}
	return exit(ExitError, "writ binder: no subcommand %q; the built-in binder is %s, and test checks a binder", args[0], corpusbinder.Name)
}

// corpusBinder serves the built-in binder over the protocol, exactly as an
// external binder would answer, so it is the reference implementation and
// another binder can wrap it. Exit 3 from bind is "no such entry".
func (a *app) corpusBinder(args []string) error {
	const use = "usage: writ binder corpus describe | list [--root <dir>] <git-dir> <commit> | bind [--root <dir>] <git-dir> <commit> <id>"
	if len(args) == 0 {
		return exit(ExitError, use)
	}
	var root string
	fs := newFlags("binder corpus "+args[0], a)
	fs.StringVar(&root, "root", "", "the corpus root in the repository (found from <dir>/_schema otherwise)")
	pos, err := parse(fs, args[1:])
	if err != nil {
		return err
	}
	b := &corpusbinder.Binder{Root: root}
	switch {
	case args[0] == "describe" && len(pos) == 0:
		id, _ := b.Describe()
		return binder.EncodeDescribe(a.out, id)
	case args[0] == "list" && len(pos) == 2:
		l, err := b.List(pos[0], pos[1])
		if err != nil {
			return err
		}
		return binder.EncodeListing(a.out, l)
	case args[0] == "bind" && len(pos) == 3:
		it, err := b.Bind(pos[0], pos[1], pos[2])
		if errors.Is(err, binder.ErrNoEntry) {
			return exit(binder.ExitNoEntry, "%v", err)
		}
		if err != nil {
			return err
		}
		return binder.EncodeItem(a.out, it)
	}
	return exit(ExitError, use)
}

func (a *app) binderTest(args []string) error {
	var o readerOpts
	var pin, vectors string
	fs := newFlags("binder test", a)
	o.register(fs, true)
	fs.StringVar(&pin, "binder", "", "the binder to test, name@version (default: the one the ledger pins, or corpus@1)")
	fs.StringVar(&vectors, "vectors", "", "a directory of golden vectors the binder ships")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return exit(ExitError, "usage: writ binder test [--binder <name>@<version>] [--at <commit>] [--vectors <dir>]")
	}
	rd, err := a.reader(o)
	if err != nil {
		return err
	}
	var id ids.Binder
	if pin != "" {
		if id, err = ids.ParseBinder(pin); err != nil {
			return exit(ExitError, "--binder: %v", err)
		}
	} else {
		id = ids.Corpus
		ref, err := ledger.Resolve(a.repo, rd.opts.branch, rd.opts.remote, rd.opts.ledgerRev)
		switch {
		case err == nil:
			l, err := ledger.Read(a.repo, ref)
			if err != nil {
				return err
			}
			l.Admit(ledger.Trust{})
			id = l.Binder()
		case !errors.Is(err, ledger.ErrNoLedger):
			return err
		}
	}
	commit, err := rd.commit()
	if err != nil {
		return err
	}
	root := o.root
	if id.Name == corpusbinder.Name && root == "" && rd.cfg != nil {
		root = rd.cfg.Root
	} else if id.Name != corpusbinder.Name && root != "" {
		return exit(ExitError, "--root is an option of the corpus binder, not of %s", id)
	}
	gitDir, err := a.repo.CommonDir()
	if err != nil {
		return err
	}
	scratch, err := os.MkdirTemp("", "writ-binder-test-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(scratch) }()

	a.printf("testing binder %s at %s\n\n", id, short(commit))
	rep := binder.Conform(binder.ConformOptions{
		Pin: id, Builtins: builtins(root), GitDir: gitDir, Commit: commit, Vectors: vectors, Scratch: scratch,
	})
	failed := 0
	for _, c := range rep {
		mark := "ok"
		if !c.OK {
			mark, failed = "FAIL", failed+1
		}
		a.printf("%-4s  %s\n", mark, c.Name)
		if c.Detail != "" {
			a.printf("      %s\n", c.Detail)
		}
	}
	if failed > 0 {
		a.printf("\nbinder %s fails %d of %d checks\n", id, failed, len(rep))
		return quiet(ExitInvalid)
	}
	a.printf("\nbinder %s passes all %d checks\n", id, len(rep))
	return nil
}
