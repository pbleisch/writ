package binder

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/pbleisch/writ/internal/gitx"
	"github.com/pbleisch/writ/internal/ids"
)

// ConformOptions is what the conformance test needs.
type ConformOptions struct {
	Pin      ids.Binder
	Builtins Builtins
	// GitDir and Commit are the repository and commit to test against.
	GitDir string
	Commit string
	// Vectors, when set, is a directory of golden vectors: one directory per
	// case, holding tree/ (the files of a commit) and list.jsonl (what list
	// must print for it, in any order).
	Vectors string
	// Scratch is an empty directory the test may write in.
	Scratch string
}

// Check is one conformance check's result.
type Check struct {
	Name   string
	OK     bool
	Detail string
}

// absentID is an id no binder should hold, for the "no such entry" check.
const absentID = "writ-binder-test:no-such-entry"

// Conform runs the conformance checks on a binder: it describes itself as
// pinned; list follows the protocol (ids pass writ's syntax, hashes are
// sha256, no id twice); list prints the same bytes twice; a working tree that
// differs from the commit changes nothing; bind agrees with list for every
// entry and exits 3 for one it does not hold; and every golden vector passes.
// A check that leaves nothing for the rest to test stops the run.
func Conform(o ConformOptions) []Check {
	var out []Check
	add := func(name string, err error, detail string) bool {
		c := Check{Name: name, OK: err == nil, Detail: detail}
		if err != nil {
			c.Detail = err.Error()
		}
		out = append(out, c)
		return err == nil
	}

	impl, in, err := locate(o.Pin, o.Builtins)
	if err == nil {
		var got ids.Binder
		if got, err = impl.Describe(); err == nil && got != o.Pin {
			err = fmt.Errorf("it describes itself as %s", got)
		}
	}
	if !add("describe answers "+o.Pin.String(), err, "") {
		return out
	}

	first, err := listRaw(impl, o.GitDir, o.Commit)
	var l *Listing
	if err == nil {
		l, err = DecodeListing(first)
	}
	if err == nil {
		if errs := CheckListing(l); len(errs) > 0 {
			err = &ContractError{Binder: o.Pin, Errs: errs}
		}
	}
	detail := ""
	if l != nil {
		bound := 0
		for _, it := range l.Items {
			if it.Bound() {
				bound++
			}
		}
		detail = fmt.Sprintf("%s: %d with a hash, %d that cannot be bound; %s",
			count(len(l.Items), "entry", "entries"), bound, len(l.Items)-bound, count(len(l.Problems), "problem", "problems"))
	}
	if !add("list follows the protocol: ids pass writ's syntax, hashes are sha256, no id twice", err, detail) {
		return out
	}

	second, err := listRaw(impl, o.GitDir, o.Commit)
	if err == nil && !bytes.Equal(first, second) {
		err = fmt.Errorf("two runs printed different bytes: %s", firstDiff(first, second))
	}
	add("list is deterministic: two runs print the same bytes", err, "")

	add("the working tree has no effect: a checkout that differs from the commit lists the same",
		workingTreeHasNoEffect(o, in, first), "")

	add("bind agrees with list for every entry", bindAgrees(impl, o, l), "")

	_, err = impl.Bind(o.GitDir, o.Commit, absentID)
	switch {
	case errors.Is(err, ErrNoEntry):
		err = nil
	case err == nil:
		err = fmt.Errorf("it answered for %s", absentID)
	}
	add("bind exits 3 for an entry it does not hold", err, "")

	if o.Vectors != "" {
		out = append(out, vectors(o, impl)...)
	}
	return out
}

// locate finds the binder a pin names, as Open does, and how to run it from
// another working directory.
func locate(pin ids.Binder, builtins Builtins) (Binder, func(dir string) Binder, error) {
	if b, ok := builtins[pin.Name]; ok {
		return b, func(string) Binder { return b }, nil
	}
	path, err := exec.LookPath(ExecPrefix + pin.Name)
	if err != nil {
		return nil, nil, &MissingError{Pin: pin}
	}
	return &Exec{Path: path}, func(dir string) Binder { return &Exec{Path: path, Dir: dir} }, nil
}

func listRaw(b Binder, gitDir, commit string) ([]byte, error) {
	if e, ok := b.(*Exec); ok {
		return e.ListRaw(gitDir, commit)
	}
	l, err := b.List(gitDir, commit)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := EncodeListing(&buf, l); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// workingTreeHasNoEffect makes a clone that shares the repository's objects,
// checks the commit out, changes every file in the checkout, and runs list
// from inside it. A binder that reads the commit's objects prints what it
// printed before.
func workingTreeHasNoEffect(o ConformOptions, in func(string) Binder, want []byte) error {
	wt := filepath.Join(o.Scratch, "worktree")
	git := gitx.Repo{Dir: o.Scratch}
	if _, err := git.Run("clone", "--quiet", "--shared", "--no-checkout", o.GitDir, wt); err != nil {
		return fmt.Errorf("could not make a checkout to test with: %w", err)
	}
	clone := gitx.Repo{Dir: wt}
	if _, err := clone.Run("-c", "core.hooksPath=/dev/null", "-c", "advice.detachedHead=false",
		"checkout", "--quiet", "--detach", o.Commit); err != nil {
		return fmt.Errorf("could not check out %s to test with: %w", o.Commit, err)
	}
	changed := 0
	err := filepath.WalkDir(wt, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, werr := f.WriteString("\nwrit binder test: this checkout differs from the commit\n")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		changed++
		return werr
	})
	if err != nil {
		return fmt.Errorf("could not change the checkout: %w", err)
	}
	got, err := listRaw(in(wt), filepath.Join(wt, ".git"), o.Commit)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("with %d files changed in a checkout, list printed different bytes: %s", changed, firstDiff(want, got))
	}
	return nil
}

func bindAgrees(b Binder, o ConformOptions, l *Listing) error {
	var bad []string
	for _, want := range l.Items {
		got, err := b.Bind(o.GitDir, o.Commit, want.ID)
		switch {
		case err != nil:
			bad = append(bad, fmt.Sprintf("%s: %v", want.ID, err))
		case *got != want:
			bad = append(bad, fmt.Sprintf("%s: list says %s and bind says %s", want.ID, describeItem(want), describeItem(*got)))
		}
	}
	if len(bad) == 0 {
		return nil
	}
	more := ""
	if len(bad) > 3 {
		more = fmt.Sprintf(" (and %d more)", len(bad)-3)
		bad = bad[:3]
	}
	return errors.New(strings.Join(bad, "; ") + more)
}

func describeItem(it Item) string {
	if it.Bound() {
		return it.Hash + " at " + it.Path
	}
	return "unbindable (" + it.Unbindable + ") at " + it.Path
}

// vectors runs each golden vector: its tree is committed to a fresh
// repository, and list must print what list.jsonl says, in any order.
func vectors(o ConformOptions, b Binder) []Check {
	entries, err := os.ReadDir(o.Vectors)
	if err != nil {
		return []Check{{Name: "golden vectors in " + o.Vectors, Detail: err.Error()}}
	}
	var out []Check
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := "vector " + e.Name()
		err := vector(o, b, e.Name())
		c := Check{Name: name, OK: err == nil}
		if err != nil {
			c.Detail = err.Error()
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		out = append(out, Check{Name: "golden vectors in " + o.Vectors, Detail: "no vector directories"})
	}
	return out
}

func vector(o ConformOptions, b Binder, name string) error {
	src := filepath.Join(o.Vectors, name)
	wantRaw, err := os.ReadFile(filepath.Join(src, "list.jsonl"))
	if err != nil {
		return err
	}
	want, err := DecodeListing(wantRaw)
	if err != nil {
		return fmt.Errorf("list.jsonl: %w", err)
	}
	repo := filepath.Join(o.Scratch, "vectors", name)
	if err := copyTree(filepath.Join(src, "tree"), repo); err != nil {
		return err
	}
	r := gitx.Repo{Dir: repo, Env: []string{
		"GIT_AUTHOR_NAME=writ", "GIT_AUTHOR_EMAIL=writ@writ.invalid", "GIT_AUTHOR_DATE=2000-01-01T00:00:00Z",
		"GIT_COMMITTER_NAME=writ", "GIT_COMMITTER_EMAIL=writ@writ.invalid", "GIT_COMMITTER_DATE=2000-01-01T00:00:00Z",
	}}
	cfg := []string{"-c", "core.autocrlf=false", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false"}
	for _, args := range [][]string{{"init", "--quiet"}, {"add", "--all"}, {"commit", "--quiet", "--allow-empty", "-m", "vector " + name}} {
		if _, err := r.Run(append(slices.Clone(cfg), args...)...); err != nil {
			return err
		}
	}
	commit, err := r.Commit("HEAD")
	if err != nil {
		return err
	}
	got, err := b.List(filepath.Join(repo, ".git"), commit)
	if err != nil {
		return err
	}
	if g, w := canonicalListing(got), canonicalListing(want); g != w {
		return fmt.Errorf("list printed\n%s\nand list.jsonl says\n%s", indent(g), indent(w))
	}
	return nil
}

func canonicalListing(l *Listing) string {
	var lines []string
	for _, it := range l.Items {
		lines = append(lines, "entry "+it.ID+" "+describeItem(it))
	}
	for _, p := range l.Problems {
		lines = append(lines, "problem "+p.String())
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func indent(s string) string {
	if s == "" {
		return "        (nothing)"
	}
	return "        " + strings.ReplaceAll(s, "\n", "\n        ")
}

func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// firstDiff names the first line two outputs disagree on.
func firstDiff(a, b []byte) string {
	al, bl := strings.Split(string(a), "\n"), strings.Split(string(b), "\n")
	for i := 0; i < len(al) || i < len(bl); i++ {
		var x, y string
		if i < len(al) {
			x = al[i]
		}
		if i < len(bl) {
			y = bl[i]
		}
		if x != y {
			return fmt.Sprintf("line %d is %.120q, then %.120q", i+1, x, y)
		}
	}
	return "they differ"
}
