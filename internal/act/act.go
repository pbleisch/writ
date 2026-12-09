// Package act is the record of one of the owner's acts: what it says, the bytes
// that are signed, its id, and the one file it is stored as.
//
// An act is signed as a record, not as a commit or a file: the signature covers
// the canonical bytes of the act alone (sorted keys, no insignificant
// whitespace, RFC 8785 string escaping), so it survives any merge, reordering
// or shallow fetch. The act's id is the SHA-256 of those same bytes, and its
// file is acts/<year>/<id>.json, so a file names its own content and two
// copies of one act are the same file.
package act

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pbleisch/writ/internal/ids"
)

// Version is the record format version this writ writes, the act's "v".
// Version 4 names the ledger it was recorded on, so it counts on no other.
// Version 3, which writ 0.2.0 wrote, names none: it is read, and counts only
// where the ledger's record seals it (see [Ledger]). Both are signed in
// writ's own envelope (see [Sig]); versions 1 and 2, signed with SSH
// signatures, are not read.
//
// An act is a person's act (by, words) or a tool's act (tool, result,
// report); its keys tell which.
const Version = 4

// UnboundVersion is the act version from before records named their ledger.
const UnboundVersion = 3

// Namespace is the signature namespace every act is signed under: the FIPS
// 204 or FIPS 205 context string, so an act's signature can never stand for
// any other signature.
const Namespace = "writ-act@v1"

// Kinds. A grant or a retire is what an act does to standing; the verb is the
// word the person used for it.
const (
	// Grant gives standing to an entry at the content its hash names.
	Grant = "grant"
	// Retire ends every grant on an entry. Editing it afterwards does not bring
	// standing back.
	Retire = "retire"
)

// Verbs. writ's vocabulary: a binder never supplies or renames one. Approve
// and ratify grant, release retires. A reader shows an entry in the words of
// the verb its grant was made with.
const (
	Approve = "approve"
	Ratify  = "ratify"
	Release = "release"
)

// KindOf is the kind of act a verb records, or "" for a word that is not a
// verb.
func KindOf(verb string) string {
	switch verb {
	case Approve, Ratify:
		return Grant
	case Release:
		return Retire
	}
	return ""
}

// TimeFormat is how "at" is written: RFC 3339, UTC, whole seconds.
const TimeFormat = "2006-01-02T15:04:05Z"

// Act is one act, as signed.
type Act struct {
	V int
	// Ledger is the id of the ledger the act was recorded on, the one its
	// ledger record names. An act of UnboundVersion has none.
	Ledger string
	Kind   string
	// Verb is the command the person used: approve, ratify or release.
	Verb string
	// Entry is the entry's id, "kind:slug" (see package ids).
	Entry string
	// Hash is the entry's binding hash when granted, and Binder the binder
	// that computed it ("name@version"). A retire carries neither: it ends
	// standing whatever the content says.
	Hash   string
	Binder string
	// AtCommit is the commit the hash was computed at.
	AtCommit string
	// At is when the act happened, in TimeFormat.
	At string
	// By is the person whose act this is. RecordedBy is the principal that
	// wrote and signed it, and the name its key is listed under.
	By         string
	RecordedBy string
	// Words are the person's own words, and Source is where they were said:
	// for a tool's act, where its report is kept.
	Words  string
	Source string
	// Tool is set on a tool's act, in place of By and Words: the tool's name
	// and version. Result is the tool's verdict, one line, and Report the
	// SHA-256 of its full output.
	Tool   string
	Result string
	Report string
}

// IsTool reports a tool's act: it carries the tool, its result and its
// report, and no person and no words.
func (a Act) IsTool() bool { return a.Tool != "" }

// Bound reports an act that names its ledger: one of this writ's version,
// not one writ 0.2.0 wrote.
func (a Act) Bound() bool { return a.V >= Version }

// Who names who made the act: the person, or the tool.
func (a Act) Who() string {
	if a.IsTool() {
		return "tool " + a.Tool
	}
	return a.By
}

// BinderOf is the binder whose hash a grant names, "" for a retire.
func (a Act) BinderOf() string {
	if a.Kind != Grant {
		return ""
	}
	return a.Binder
}

// field is one key of the canonical form: a string, an integer, or a list of
// strings.
type field struct {
	key  string
	str  string
	num  int
	isN  bool
	list []string
	isL  bool
}

// fields returns the act's keys in canonical (sorted) order. A retire omits
// the hash and what computed it; a tool's act has its own keys.
func (a Act) fields() []field {
	if a.IsTool() {
		return a.toolFields()
	}
	grant := a.Kind != Retire
	out := []field{
		{key: "at", str: a.At},
		{key: "at_commit", str: a.AtCommit},
	}
	if grant {
		out = append(out, field{key: "binder", str: a.Binder})
	}
	out = append(out,
		field{key: "by", str: a.By},
		field{key: "entry", str: a.Entry},
	)
	if grant {
		out = append(out, field{key: "hash", str: a.Hash})
	}
	out = append(out, field{key: "kind", str: a.Kind})
	if a.Bound() {
		out = append(out, field{key: "ledger", str: a.Ledger})
	}
	return append(out,
		field{key: "recorded_by", str: a.RecordedBy},
		field{key: "source", str: a.Source},
		field{key: "v", num: a.V, isN: true},
		field{key: "verb", str: a.Verb},
		field{key: "words", str: a.Words},
	)
}

// toolFields are a tool's act's keys, sorted: the tool, its result and its
// report take the place of the person and their words.
func (a Act) toolFields() []field {
	out := []field{
		{key: "at", str: a.At},
		{key: "at_commit", str: a.AtCommit},
	}
	if a.Kind != Retire {
		out = append(out, field{key: "binder", str: a.Binder})
	}
	out = append(out, field{key: "entry", str: a.Entry})
	if a.Kind != Retire {
		out = append(out, field{key: "hash", str: a.Hash})
	}
	out = append(out, field{key: "kind", str: a.Kind})
	if a.Bound() {
		out = append(out, field{key: "ledger", str: a.Ledger})
	}
	return append(out,
		field{key: "recorded_by", str: a.RecordedBy},
		field{key: "report", str: a.Report},
		field{key: "result", str: a.Result},
		field{key: "source", str: a.Source},
		field{key: "tool", str: a.Tool},
		field{key: "v", num: a.V, isN: true},
		field{key: "verb", str: a.Verb},
	)
}

// Canonical is the bytes that are signed and hashed into the id.
func (a Act) Canonical() []byte {
	var b strings.Builder
	b.WriteByte('{')
	for i, f := range a.fields() {
		if i > 0 {
			b.WriteByte(',')
		}
		writeString(&b, f.key)
		b.WriteByte(':')
		f.write(&b)
	}
	b.WriteByte('}')
	return []byte(b.String())
}

func (f field) write(b *strings.Builder) {
	switch {
	case f.isN:
		fmt.Fprintf(b, "%d", f.num)
	case f.isL:
		b.WriteByte('[')
		for i, s := range f.list {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, s)
		}
		b.WriteByte(']')
	default:
		writeString(b, f.str)
	}
}

// writeIndented writes a field's value as a file holds it: a list one string
// to a line, under the field's own indent, and anything else as in the
// canonical form.
func (f field) writeIndented(b *strings.Builder, indent string) {
	if !f.isL || len(f.list) == 0 {
		f.write(b)
		return
	}
	b.WriteString("[\n")
	for i, s := range f.list {
		b.WriteString(indent + "  ")
		writeString(b, s)
		if i < len(f.list)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString(indent + "]")
}

// ID is the SHA-256 of the canonical bytes, lowercase hex.
func (a Act) ID() string {
	sum := sha256.Sum256(a.Canonical())
	return hex.EncodeToString(sum[:])
}

// Path is where the act's file lives on the ledger branch.
func (a Act) Path() string {
	return "acts/" + a.At[:4] + "/" + a.ID() + ".json"
}

// Time is At parsed. It is only meaningful on a valid act.
func (a Act) Time() time.Time {
	t, _ := time.Parse(TimeFormat, a.At)
	return t
}

var (
	hexHash   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hexCommit = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	hexID     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Validate reports the first way an act is not well formed.
func (a Act) Validate() error {
	if err := validBinding("act", a.V, Version, UnboundVersion, a.Ledger); err != nil {
		return err
	}
	if err := a.validVerb(); err != nil {
		return err
	}
	if a.Kind == Grant && !hexHash.MatchString(a.Hash) {
		return fmt.Errorf("hash %q is not sha256:<64 hex>", a.Hash)
	}
	if err := ids.Check(a.Entry); err != nil {
		return fmt.Errorf("entry: %w", err)
	}
	if !hexCommit.MatchString(a.AtCommit) {
		return fmt.Errorf("at_commit %q is not a full commit id", a.AtCommit)
	}
	if t, err := time.Parse(TimeFormat, a.At); err != nil || t.Format(TimeFormat) != a.At {
		return fmt.Errorf("at %q is not an RFC 3339 UTC time in whole seconds", a.At)
	}
	if err := ValidPrincipal("recorded_by", a.RecordedBy); err != nil {
		return err
	}
	if a.IsTool() {
		return a.validTool()
	}
	if a.Result != "" || a.Report != "" {
		return errors.New("a person's act carries words, not a tool's result or report")
	}
	for _, f := range []struct{ name, value string }{{"by", a.By}, {"source", a.Source}} {
		if err := oneLine(f.name, f.value); err != nil {
			return err
		}
	}
	if strings.TrimSpace(a.Words) == "" {
		return errors.New("words are empty, and every act carries the owner's own words")
	}
	if !utf8.ValidString(a.Words) {
		return errors.New("words are not valid UTF-8")
	}
	return nil
}

func (a Act) validVerb() error {
	kind := KindOf(a.Verb)
	if kind == "" {
		return fmt.Errorf("verb %q is not %s, %s or %s", a.Verb, Approve, Ratify, Release)
	}
	if a.Kind != Grant && a.Kind != Retire {
		return fmt.Errorf("kind %q is neither %s nor %s", a.Kind, Grant, Retire)
	}
	if kind != a.Kind {
		return fmt.Errorf("verb %s records a %s, not a %s", a.Verb, kind, a.Kind)
	}
	if a.Kind == Retire {
		if a.Hash != "" || a.Binder != "" {
			return errors.New("a retire carries no hash and no binder")
		}
		return nil
	}
	if _, err := ids.ParseBinder(a.Binder); err != nil {
		return err
	}
	return nil
}

// validTool checks what a tool's act carries in place of a person and their
// words: the tool, a one-line result, the report's digest and its source.
func (a Act) validTool() error {
	if a.By != "" || a.Words != "" {
		return errors.New("a tool's act carries the tool and its result, not a person or words")
	}
	for _, f := range []struct{ name, value string }{{"tool", a.Tool}, {"result", a.Result}, {"source", a.Source}} {
		if err := oneLine(f.name, f.value); err != nil {
			return err
		}
	}
	if !hexHash.MatchString(a.Report) {
		return fmt.Errorf("report %q is not sha256:<64 hex>", a.Report)
	}
	return nil
}

// validBinding checks a record's version and the ledger it names: a record of
// the current version names one, by its 64 hex id, and one of the unbound
// version, from before records named their ledger, names none.
func validBinding(what string, v, current, unbound int, ledger string) error {
	switch {
	case v != current && v != unbound:
		return fmt.Errorf("v is %d, and this writ reads %s versions %d and %d", v, what, unbound, current)
	case v == current && !hexID.MatchString(ledger):
		return fmt.Errorf("ledger %q is not a ledger id, 64 lowercase hex", ledger)
	case v == unbound && ledger != "":
		return fmt.Errorf("a %s of version %d names no ledger", what, unbound)
	}
	return nil
}

// ValidPrincipal reports why a name cannot be a signer principal.
func ValidPrincipal(name, value string) error {
	if err := oneLine(name, value); err != nil {
		return err
	}
	if strings.ContainsAny(value, " \t,\"*?!") {
		return fmt.Errorf("%s %q cannot be a signer principal: no spaces, commas, quotes or patterns", name, value)
	}
	return nil
}

func oneLine(name, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is empty", name)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", name)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", name)
		}
	}
	return nil
}

// writeString writes a JSON string as RFC 8785 does: only the quote, the
// backslash and control characters are escaped, using the short forms where
// JSON has them and \u00xx (lowercase) otherwise. Everything else is literal
// UTF-8.
func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}
