// Package schema reads the part of a corpus schema the corpus@1 binder depends
// on: a kind's type, its hash list, and its body. Fields, links, id shapes,
// descriptions and icons are the corpus checker's business, not writ's
// (docs/design.md, "corpus@1").
//
// What is read here, and how, is lifted from kept's internal/schema at commit
// 29d819c so that a binding hash computed by kept and one computed by writ are
// the same bytes. The section identifier rule in section.go is frozen for the
// same reason: it lands in the binding preimage.
package schema

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
)

// Dir is the directory under the corpus root that holds the schemas.
const Dir = "_schema"

// Reserved names a hash list may use in place of a field name (kept decision
// 0003, 0040).
const (
	// HashBody names the whole markdown block.
	HashBody = "body"
	// HashBodyPrefix names one declared H2 section: "body.<section>".
	HashBodyPrefix = "body."
	// HashLinksPrefix names the authored links of one relation:
	// "links.<relation>".
	HashLinksPrefix = "links."
)

// Schema is the narrow view of one _schema/<type>.yaml.
type Schema struct {
	Type string

	// Hash names what a grant is keyed to. Empty means nothing about the kind
	// binds, so an entry of it can never be granted.
	Hash []string

	// Body names the prose field the markdown block becomes, when the body is
	// one thing. It is empty for a sectioned kind.
	Body string

	// Sections are the H2 section identifiers a sectioned kind declares, in the
	// order the schema wrote them.
	Sections []string
}

// DeclaresSection reports whether the schema names this body section. Only a
// declared section may bind (kept decision 0040).
func (s *Schema) DeclaresSection(id string) bool {
	return slices.Contains(s.Sections, id)
}

// Bindable reports whether an entry of this kind can be granted at all.
func (s *Schema) Bindable() bool { return len(s.Hash) > 0 }

// Set is the schemas of one corpus, by type.
type Set struct {
	byType map[string]*Schema
}

// File is one schema file: its name inside the schema directory, and its bytes.
type File struct {
	Name string
	Data []byte
}

// Parse reads every schema file in a schema directory. A file that does not
// parse is an error, not a diagnostic: every entry of that kind would otherwise
// be hashed against nothing.
func Parse(files []File) (*Set, error) {
	set := &Set{byType: map[string]*Schema{}}
	sorted := slices.Clone(files)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	for _, f := range sorted {
		if !IsYAML(f.Name) {
			continue
		}
		s, err := parse(f.Data)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", Dir, f.Name, err)
		}
		if s.Type == "" {
			// The filename is the fallback, not the identity.
			s.Type = strings.TrimSuffix(f.Name, path.Ext(f.Name))
		}
		if prior, ok := set.byType[s.Type]; ok {
			return nil, fmt.Errorf("%s/%s: two schemas declare type %q", Dir, f.Name, prior.Type)
		}
		set.byType[s.Type] = s
	}
	return set, nil
}

// IsYAML reports whether a schema directory entry is read as a schema.
func IsYAML(name string) bool {
	ext := path.Ext(name)
	return ext == ".yaml" || ext == ".yml"
}

// For returns the schema for a type.
func (s *Set) For(kind string) (*Schema, bool) {
	sc, ok := s.byType[kind]
	return sc, ok
}

// Types returns every declared type, sorted.
func (s *Set) Types() []string {
	out := make([]string, 0, len(s.byType))
	for t := range s.byType {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// file is the on-disk shape of the keys writ reads. The decoder and its
// version are kept's, so a value decodes to the same Go value in both tools.
type file struct {
	Type string   `yaml:"type"`
	Hash []string `yaml:"hash"`
	Body any      `yaml:"body"`
}

func parse(src []byte) (*Schema, error) {
	var f file
	if err := yaml.Unmarshal(src, &f); err != nil {
		return nil, err
	}
	s := &Schema{Type: f.Type, Hash: f.Hash}
	if err := s.readBody(f.Body); err != nil {
		return nil, err
	}
	return s, nil
}

// readBody reads what the markdown block becomes: a string names one prose
// field, a list names the H2 sections. A declared section name that is not
// already an identifier is an error, because "body.Decision" and
// "body.decision" would otherwise be two spellings of one binding field.
func (s *Schema) readBody(v any) error {
	switch t := v.(type) {
	case nil:
		return nil
	case string:
		s.Body = t
		return nil
	case []any:
		for _, item := range t {
			name, ok := item.(string)
			if !ok {
				return fmt.Errorf("body: section name %v is not a string", item)
			}
			if !IsSectionID(name) {
				return fmt.Errorf(
					"body: %q is not a section identifier, and a schema declares identifiers rather than headings: write %q",
					name, SectionID(name))
			}
			if slices.Contains(s.Sections, name) {
				return fmt.Errorf("body: section %q is declared twice", name)
			}
			s.Sections = append(s.Sections, name)
		}
		return nil
	default:
		return fmt.Errorf("body: %T is neither a prose field name nor a list of sections", v)
	}
}
