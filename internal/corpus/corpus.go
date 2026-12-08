// Package corpus reads a kept-layout corpus from any file source: a git tree
// at a commit, or a directory in tests.
//
// It reads what the binding hash needs and nothing more: each schema's hash
// and body, and each entry's id, fields, body sections and authored links. The
// rules are lifted from kept's internal/corpus at 29d819c: identity comes from
// frontmatter and never from the filename (kept decision 0021), a file that is
// not an entry is skipped rather than fatal, and two entries claiming one id is
// the one thing that stops a load.
//
// Validating fields, checking links and numbering belong to the corpus's own
// checker, not here.
package corpus

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode"

	"github.com/pbleisch/writ/internal/schema"
)

// Source is a set of files, named by slash-separated paths relative to the
// repository root.
type Source interface {
	// Files lists every regular file, in any order.
	Files() []string
	// Read returns one file's bytes.
	Read(name string) ([]byte, error)
}

// Entry is one entry as it was read.
type Entry struct {
	// ID is "type:slug". The slug is authored in frontmatter; the type is the
	// directory the file sits under.
	ID   string
	Kind string
	// Path is where it was read from, relative to the repository root. A
	// diagnostic, never an identity.
	Path string

	// Fields is the frontmatter's fields: block, which is where everything
	// that binds lives (kept decision 0010).
	Fields map[string]any
	// Body is the markdown after the frontmatter, trimmed as kept trims it.
	Body string
	// Sections are the body's H2 sections in written order.
	Sections []Section
	// Links are the authored edges, frontmatter first then prose.
	Links []Link
}

// Section returns one body section's prose. found is false when no heading
// produced this identifier, which is different from a present, empty section.
// ambiguous is true when more than one heading produced it.
func (e *Entry) Section(id string) (text string, found, ambiguous bool) {
	for _, s := range e.Sections {
		if s.ID != id {
			continue
		}
		if found {
			return "", true, true
		}
		text, found = s.Text, true
	}
	return text, found, false
}

// Problem is a file that was skipped because it is not an entry.
type Problem struct {
	Path   string
	Detail string
}

// Corpus is a loaded corpus.
type Corpus struct {
	// Root is the corpus root relative to the repository root, "" for the
	// repository root itself.
	Root     string
	Schemas  *schema.Set
	Problems []Problem

	entries []*Entry
	byID    map[string]*Entry
	bySlug  map[string][]*Entry
}

// DuplicateIDError is two entries claiming one id. The map from id to entry
// would be a lie, so the corpus does not load.
type DuplicateIDError struct {
	ID    string
	Paths []string
}

func (e *DuplicateIDError) Error() string {
	return fmt.Sprintf("%d entries claim %s: %s", len(e.Paths), e.ID, strings.Join(e.Paths, ", "))
}

// Load reads the corpus rooted at root ("" or "." for the repository root).
func Load(src Source, root string) (*Corpus, error) {
	root = cleanRoot(root)
	prefix := ""
	if root != "" {
		prefix = root + "/"
	}

	var schemaFiles []schema.File
	byKind := map[string][]string{}
	hasRoot := false
	for _, name := range src.Files() {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		hasRoot = true
		rel := strings.TrimPrefix(name, prefix)
		dir, rest, nested := strings.Cut(rel, "/")
		if !nested {
			// A file sitting at the corpus root is not an entry.
			continue
		}
		if dir == schema.Dir {
			if !strings.Contains(rest, "/") {
				schemaFiles = append(schemaFiles, schema.File{Name: rest, Data: nil})
			}
			continue
		}
		if strings.HasPrefix(dir, "_") || strings.HasPrefix(dir, ".") {
			continue
		}
		if !walkable(rest) {
			continue
		}
		byKind[dir] = append(byKind[dir], name)
	}
	if !hasRoot {
		return nil, fmt.Errorf("no corpus at %s", displayRoot(root))
	}

	for i := range schemaFiles {
		if !schema.IsYAML(schemaFiles[i].Name) {
			continue
		}
		data, err := src.Read(prefix + schema.Dir + "/" + schemaFiles[i].Name)
		if err != nil {
			return nil, err
		}
		schemaFiles[i].Data = data
	}
	schemas, err := schema.Parse(schemaFiles)
	if err != nil {
		return nil, err
	}

	c := &Corpus{
		Root:    root,
		Schemas: schemas,
		byID:    map[string]*Entry{},
		bySlug:  map[string][]*Entry{},
	}

	kinds := make([]string, 0, len(byKind))
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)

	claims := map[string][]string{}
	for _, kind := range kinds {
		sc, _ := schemas.For(kind)
		names := byKind[kind]
		sort.Strings(names)
		for _, name := range names {
			data, err := src.Read(name)
			if err != nil {
				c.Problems = append(c.Problems, Problem{Path: name, Detail: err.Error()})
				continue
			}
			e, why := read(name, kind, data, sc)
			if e == nil {
				c.Problems = append(c.Problems, Problem{Path: name, Detail: why})
				continue
			}
			claims[e.ID] = append(claims[e.ID], name)
			if _, taken := c.byID[e.ID]; !taken {
				c.byID[e.ID] = e
				c.entries = append(c.entries, e)
				_, slug := SplitRef(e.ID)
				c.bySlug[slug] = append(c.bySlug[slug], e)
			}
		}
	}

	ids := make([]string, 0, len(claims))
	for id := range claims {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if len(claims[id]) > 1 {
			return nil, &DuplicateIDError{ID: id, Paths: claims[id]}
		}
	}

	sort.Slice(c.entries, func(i, j int) bool { return c.entries[i].ID < c.entries[j].ID })
	return c, nil
}

// walkable reports whether a path below a type directory is read: a .md file,
// with no component below the type directory starting with a dot.
func walkable(rest string) bool {
	parts := strings.Split(rest, "/")
	for _, p := range parts {
		if strings.HasPrefix(p, ".") {
			return false
		}
	}
	return path.Ext(parts[len(parts)-1]) == ".md"
}

func cleanRoot(root string) string {
	root = strings.Trim(path.Clean("/"+strings.TrimSpace(root)), "/")
	if root == "." {
		return ""
	}
	return root
}

func displayRoot(root string) string {
	if root == "" {
		return "the repository root"
	}
	return root + "/"
}

// All returns every entry, sorted by id.
func (c *Corpus) All() []*Entry {
	out := make([]*Entry, len(c.entries))
	copy(out, c.entries)
	return out
}

// Get returns the entry with this exact "type:slug" id.
func (c *Corpus) Get(id string) (*Entry, bool) {
	e, ok := c.byID[id]
	return e, ok
}

// Lookup resolves an entry a person typed: a "type:slug", or a bare slug when
// only one type answers to it.
func (c *Corpus) Lookup(ref string) (*Entry, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, fmt.Errorf("no entry named")
	}
	if e, ok := c.byID[ref]; ok {
		return e, nil
	}
	if kind, _ := SplitRef(ref); kind != "" {
		return nil, &NotFoundError{Ref: ref}
	}
	switch found := c.bySlug[ref]; len(found) {
	case 0:
		return nil, &NotFoundError{Ref: ref}
	case 1:
		return found[0], nil
	default:
		ids := make([]string, len(found))
		for i, e := range found {
			ids[i] = e.ID
		}
		sort.Strings(ids)
		return nil, fmt.Errorf("%s could mean %s; name the type", ref, strings.Join(ids, " or "))
	}
}

// NotFoundError is an entry the corpus does not hold.
type NotFoundError struct{ Ref string }

func (e *NotFoundError) Error() string { return "no entry " + e.Ref }

// Ref is "type:slug".
func Ref(kind, slug string) string { return kind + ":" + slug }

// SplitRef separates a "type:slug" reference. An unqualified one has no type.
func SplitRef(ref string) (kind, slug string) {
	kind, slug, found := strings.Cut(ref, ":")
	if !found {
		return "", ref
	}
	return kind, slug
}

// read turns one file into an entry, or says why it is not one.
func read(name, kind string, src []byte, sc *schema.Schema) (*Entry, string) {
	front, body, err := split(src)
	if err != nil {
		return nil, err.Error() + ", so this is not an entry"
	}
	fm, err := decode(front)
	if err != nil {
		line, _, _ := strings.Cut(err.Error(), "\n")
		return nil, "frontmatter is not YAML: " + line
	}

	slug, why := readID(kind, fm)
	if slug == "" {
		return nil, why
	}

	fields := asStringMap(fm["fields"])
	if fields == nil {
		fields = map[string]any{}
	}

	authored, _ := linksFromFrontmatter(fm["links"])
	return &Entry{
		ID:       Ref(kind, slug),
		Kind:     kind,
		Path:     name,
		Fields:   fields,
		Body:     body,
		Sections: Sections(body),
		Links:    merge(authored, linksFromBody(body)),
	}, ""
}

// readID reads the authored slug. A frontmatter id may be bare or qualified as
// "type:slug"; a qualifier that contradicts the directory does not change the
// type, which is the directory's.
func readID(kind string, fm map[string]any) (string, string) {
	raw, present := fm["id"]
	if !present {
		return "", "no id in frontmatter, so nothing names this entry"
	}
	text := strings.TrimSpace(asString(raw))
	if text == "" {
		return "", fmt.Sprintf("id is %v, which names nothing", raw)
	}
	_, slug := SplitRef(text)
	if bad := BadSlug(slug); bad != "" {
		return "", fmt.Sprintf("id %q %s", slug, bad)
	}
	return slug, ""
}

// BadSlug says why a slug cannot be used, or "" if it can.
func BadSlug(slug string) string {
	switch {
	case slug == "":
		return "is empty"
	case slug == "." || slug == "..":
		return "is a directory reference"
	case strings.ContainsAny(slug, `/\`):
		return "contains a path separator"
	}
	for _, r := range slug {
		if unicode.IsSpace(r) {
			return "contains whitespace"
		}
		if unicode.IsControl(r) {
			return "contains a control character"
		}
	}
	return ""
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

// asStringMap accepts either shape a YAML mapping may arrive in.
func asStringMap(v any) map[string]any {
	switch t := v.(type) {
	case map[string]any:
		return t
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[fmt.Sprint(k)] = val
		}
		return out
	}
	return nil
}
