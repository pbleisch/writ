// Package ids is writ's id syntax: the one thing about an entry writ owns.
//
// An entry id is "kind:slug". writ validates the syntax so an id serializes
// safely into an act, a commit message, a table and JSON, and derives the kind
// from it for grouping. What a kind or a slug means is the binder's business.
//
// The grammar:
//
//	id      = kind ":" slug
//	kind    = 1*kchar            ; no ":" "/" "\", whitespace or control characters
//	slug    = segment *( "/" segment )
//	segment = 1*schar            ; no "/" "\", whitespace or control characters,
//	                             ; and never "." or ".."
//
// The whole id is valid UTF-8 and at most MaxLen bytes. A slug may contain ":"
// (the kind ends at the first one). "/" only separates non-empty segments, so a
// slug can name a path such as file:docs/plans/search.md and still never climb
// out of one ("..") or start at a root ("/").
//
// A binder names itself "name@version" ([Binder]).
package ids

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxLen bounds an id, in bytes.
const MaxLen = 1024

// Check reports why an id is not "kind:slug" under writ's grammar, or nil.
func Check(id string) error {
	if !utf8.ValidString(id) {
		return fmt.Errorf("id %q is not valid UTF-8", id)
	}
	if len(id) > MaxLen {
		return fmt.Errorf("id %.40q... is longer than %d bytes", id, MaxLen)
	}
	kind, slug, ok := strings.Cut(id, ":")
	if !ok || kind == "" || slug == "" {
		return fmt.Errorf("id %q is not kind:slug", id)
	}
	for _, r := range id {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("id %q contains whitespace or a control character", id)
		}
	}
	if strings.ContainsAny(id, `\`) {
		return fmt.Errorf("id %q contains a backslash", id)
	}
	if strings.Contains(kind, "/") {
		return fmt.Errorf("id %q has a / in its kind", id)
	}
	for seg := range strings.SplitSeq(slug, "/") {
		switch seg {
		case "":
			return fmt.Errorf("id %q has an empty slug segment (a leading, trailing or doubled /)", id)
		case ".", "..":
			return fmt.Errorf("id %q has a %q slug segment", id, seg)
		}
	}
	return nil
}

// Split separates "kind:slug". An id with no ":" has no kind.
func Split(id string) (kind, slug string) {
	kind, slug, found := strings.Cut(id, ":")
	if !found {
		return "", id
	}
	return kind, slug
}

// Kind is the id's kind, or "" when it has none.
func Kind(id string) string {
	k, _ := Split(id)
	return k
}

// Binder is a binder's identity: its name and the version of its rules. Two
// hashes answer the same question only when their binders are equal.
type Binder struct {
	Name    string
	Version int
}

// Corpus is the built-in binder: kept's norm:1 binding hash over a kept-layout
// corpus. An act that names no binder (a version 1 act, "norm": 1) was hashed
// by it.
var Corpus = Binder{Name: "corpus", Version: 1}

var binderName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// String is "name@version", the form an act and a pin record.
func (b Binder) String() string { return b.Name + "@" + strconv.Itoa(b.Version) }

// IsZero reports an unset identity.
func (b Binder) IsZero() bool { return b == Binder{} }

// CheckName reports why a binder name is not usable: it becomes part of an
// executable's name (writ-binder-<name>), so it is lowercase letters, digits
// and dashes.
func CheckName(name string) error {
	if !binderName.MatchString(name) {
		return fmt.Errorf("binder name %q is not lowercase letters, digits and dashes", name)
	}
	return nil
}

// ParseBinder reads "name@version". The version is a positive integer written
// without leading zeros, so one identity has one spelling.
func ParseBinder(s string) (Binder, error) {
	name, ver, ok := strings.Cut(s, "@")
	if !ok {
		return Binder{}, fmt.Errorf("binder %q is not name@version", s)
	}
	if err := CheckName(name); err != nil {
		return Binder{}, err
	}
	n, err := strconv.Atoi(ver)
	if err != nil || n < 1 || strconv.Itoa(n) != ver {
		return Binder{}, fmt.Errorf("binder %q: the version is not a positive integer", s)
	}
	return Binder{Name: name, Version: n}, nil
}
