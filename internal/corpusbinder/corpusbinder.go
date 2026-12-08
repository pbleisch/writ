// Package corpusbinder is the built-in binder, corpus@1: kept's norm:1
// binding hash over a kept-layout corpus of typed markdown entries. It is
// writ's default binder and the reference implementation of the binder
// protocol: `writ binder corpus describe|list|bind` serves exactly what writ
// asks of it in-process.
//
// Everything corpus-specific lives here or below: finding the corpus root,
// the schema files, frontmatter, sections, links and the norm:1 preimage.
package corpusbinder

import (
	"errors"
	"fmt"
	"strings"

	"github.com/pbleisch/writ/internal/binder"
	"github.com/pbleisch/writ/internal/canonical"
	"github.com/pbleisch/writ/internal/corpus"
	"github.com/pbleisch/writ/internal/gitx"
	"github.com/pbleisch/writ/internal/ids"
	"github.com/pbleisch/writ/internal/schema"
)

// Name is the binder's name.
const Name = "corpus"

// Binder is corpus@1. Root is the corpus root in the repository ("." for the
// repository root); empty finds it at each commit: docs/ when docs/_schema
// exists, else the repository root when _schema does.
type Binder struct {
	Root string
}

var _ binder.Binder = (*Binder)(nil)

// Describe names it: corpus@1.
func (b *Binder) Describe() (ids.Binder, error) { return ids.Corpus, nil }

// List lists every entry of the corpus at the commit, with its norm:1 hash or
// why it has none. A file under a kind's directory that is not an entry, or
// whose id writ's syntax refuses, is a problem rather than an entry.
func (b *Binder) List(gitDir, commit string) (*binder.Listing, error) {
	c, err := b.Load(gitx.Repo{Dir: gitDir}, commit)
	if err != nil {
		return nil, err
	}
	l := &binder.Listing{}
	for _, e := range c.All() {
		if err := ids.Check(e.ID); err != nil {
			l.Problems = append(l.Problems, binder.Problem{Problem: e.Path, Detail: err.Error() + ", so writ cannot name this entry"})
			continue
		}
		l.Items = append(l.Items, bind(c, e))
	}
	for _, p := range c.Problems {
		l.Problems = append(l.Problems, binder.Problem{Problem: p.Path, Detail: p.Detail})
	}
	return l, nil
}

// Bind answers for one "kind:slug" id.
func (b *Binder) Bind(gitDir, commit, id string) (*binder.Item, error) {
	c, err := b.Load(gitx.Repo{Dir: gitDir}, commit)
	if err != nil {
		return nil, err
	}
	e, ok := c.Get(id)
	if !ok {
		return nil, &binder.NoEntryError{ID: id}
	}
	it := bind(c, e)
	return &it, nil
}

func bind(c *corpus.Corpus, e *corpus.Entry) binder.Item {
	it := binder.Item{ID: e.ID, Path: e.Path}
	sc, _ := c.Schemas.For(e.Kind)
	h, err := canonical.Bind(e, sc)
	if err != nil {
		var u *canonical.Unbindable
		if errors.As(err, &u) {
			it.Unbindable = u.Why
		} else {
			it.Unbindable = err.Error()
		}
		return it
	}
	it.Hash = h.String()
	return it
}

// Load reads the corpus at a commit, from the commit's objects.
func (b *Binder) Load(r gitx.Repo, commit string) (*corpus.Corpus, error) {
	root := b.Root
	if root == "" {
		found, err := FindRoot(r, commit)
		if err != nil {
			return nil, err
		}
		root = found
	}
	if root == "." {
		root = ""
	}
	src, err := gitx.NewTreeSource(r, commit, strings.Trim(root, "/"))
	if err != nil {
		return nil, err
	}
	c, err := corpus.Load(src, root)
	if err != nil {
		return nil, fmt.Errorf("reading the corpus at %s: %w", short(commit), err)
	}
	return c, nil
}

// FindRoot finds the corpus root at a commit: docs/ if it has a schema
// directory, else the repository root if it does.
func FindRoot(r gitx.Repo, commit string) (string, error) {
	files, err := r.LsTree(commit)
	if err != nil {
		return "", err
	}
	var docs, top bool
	for _, f := range files {
		docs = docs || strings.HasPrefix(f.Path, "docs/"+schema.Dir+"/")
		top = top || strings.HasPrefix(f.Path, schema.Dir+"/")
	}
	switch {
	case docs:
		return "docs", nil
	case top:
		return ".", nil
	}
	return "", fmt.Errorf("no corpus at %s: neither docs/%s/ nor %s/ exists; pass --root", short(commit), schema.Dir, schema.Dir)
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
