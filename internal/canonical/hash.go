// Package canonical computes an entry's binding hash: the digest a grant is
// keyed to. It is kept's norm:1 hash, lifted from kept's internal/canonical at
// commit 29d819c, so a hash kept computes and one writ computes over the same
// content are the same bytes. testdata/golden holds kept's own outputs and the
// tests prove the two agree.
//
// Standing is not stored with the entry. A grant names a content hash, so an
// entry edited outside the tool simply stops matching and stops having standing.
// That only works if the hash is stable against every difference that is not a
// change of content: the schema's hash list decides what binds (kept decision
// 0003), and normalization happens inside the hash (kept decision 0022).
//
// Nothing here may change without [Version] changing with it.
package canonical

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pbleisch/writ/internal/corpus"
	"github.com/pbleisch/writ/internal/schema"
)

// Algorithm is the digest the binding hash uses.
const Algorithm = "sha256"

// domain separates this preimage from anything else hashed with the same
// function. It is kept's domain string, unchanged, because the preimage must be
// byte-identical to kept's.
const domain = "kept/binding-hash"

// Hash is a digest over an entry's binding content, and the rules version that
// produced it.
type Hash struct {
	Algorithm string
	Digest    string // lowercase hex
	Norm      int
}

// String is "sha256:<hex>", the form an act records.
func (h Hash) String() string {
	if h.Digest == "" {
		return ""
	}
	return h.Algorithm + ":" + h.Digest
}

// Short abbreviates for a table. Acts always carry the whole digest.
func (h Hash) Short() string {
	if len(h.Digest) < 12 {
		return h.String()
	}
	return h.Algorithm + ":" + h.Digest[:12]
}

// Equal compares digest, algorithm and rules version. A digest that agrees
// under different rules answered a different question.
func (h Hash) Equal(other Hash) bool {
	return h.Algorithm == other.Algorithm && h.Digest == other.Digest && h.Norm == other.Norm
}

// Parse reads a hash back off an act.
func Parse(s string, normVersion int) Hash {
	algorithm, digest, found := strings.Cut(s, ":")
	if !found {
		return Hash{Algorithm: Algorithm, Digest: s, Norm: normVersion}
	}
	return Hash{Algorithm: algorithm, Digest: digest, Norm: normVersion}
}

// Unbindable is returned when an entry has no binding content to hash, so it
// cannot be granted at all. A hash over nothing would survive every edit.
type Unbindable struct {
	Entry string
	Why   string
}

func (e *Unbindable) Error() string {
	return fmt.Sprintf("%s cannot be granted: %s", e.Entry, e.Why)
}

// Bind computes an entry's binding hash. sc is the entry's kind's schema, or
// nil when the corpus has none, which is a refusal.
//
// The schema's hash list is read as a set: reordering it changes nothing, and
// adding or removing a name changes every hash of the kind.
func Bind(e *corpus.Entry, sc *schema.Schema) (Hash, error) {
	if sc == nil {
		return Hash{}, &Unbindable{
			Entry: e.ID,
			Why: fmt.Sprintf("no %s/%s.yaml, so nothing declares what binds and there is nothing to key a grant to",
				schema.Dir, e.Kind),
		}
	}
	if len(sc.Hash) == 0 {
		return Hash{}, &Unbindable{
			Entry: e.ID,
			Why:   fmt.Sprintf("the %s schema declares hash: [], so nothing about a %s binds", sc.Type, sc.Type),
		}
	}

	names := append([]string(nil), sc.Hash...)
	sort.Strings(names)

	enc := NewEncoder(fmt.Sprintf("%s\nnorm:%d\n", domain, Version))
	enc.List(len(names))

	for _, name := range names {
		value, held, err := resolve(name, e, sc)
		if err != nil {
			return Hash{}, &Unbindable{Entry: e.ID, Why: err.Error()}
		}
		enc.Text(name)
		if !held {
			enc.Absent()
			continue
		}
		enc.Present()
		enc.Value(value)
	}

	return Hash{Algorithm: Algorithm, Digest: enc.Digest(), Norm: Version}, nil
}

// resolve says what one name in a hash list stands for: the whole body, one
// declared body section, the authored links of one relation, or a field under
// fields:.
func resolve(name string, e *corpus.Entry, sc *schema.Schema) (value any, held bool, err error) {
	switch {
	case name == schema.HashBody:
		// The markdown block always exists, even when it is empty.
		return e.Body, true, nil

	case strings.HasPrefix(name, schema.HashBodyPrefix):
		return section(strings.TrimPrefix(name, schema.HashBodyPrefix), e, sc)

	case strings.HasPrefix(name, schema.HashLinksPrefix):
		relation := strings.TrimPrefix(name, schema.HashLinksPrefix)
		return authoredLinks(e, relation), true, nil

	default:
		v, ok := e.Fields[name]
		return v, ok, nil
	}
}

// authoredLinks returns the sorted targets of one relation from the links the
// entry's own author wrote. A _links manifest never binds: anyone able to write
// a file next to an entry could otherwise change what its grant covers.
func authoredLinks(e *corpus.Entry, relation string) []any {
	var out []string
	for _, l := range e.Links {
		if l.Relation != relation {
			continue
		}
		out = append(out, l.Target)
	}
	sort.Strings(out)

	items := make([]any, len(out))
	for i, t := range out {
		items[i] = t
	}
	return items
}

// section resolves one body section (kept decision 0040). An undeclared
// section cannot bind, two headings naming one section cannot bind, and a
// declared section the entry lacks is absent, which is not the same as empty.
func section(id string, e *corpus.Entry, sc *schema.Schema) (any, bool, error) {
	if !sc.DeclaresSection(id) {
		return nil, false, fmt.Errorf(
			"the %s schema binds on %s%s and declares no such section, so nothing says which prose that is",
			sc.Type, schema.HashBodyPrefix, id)
	}
	text, held, ambiguous := e.Section(id)
	if ambiguous {
		return nil, false, fmt.Errorf(
			"two headings name the section %q, and nothing picks one; rename one of them",
			id)
	}
	return text, held, nil
}
