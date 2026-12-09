package act

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// AsideVersion is the set-aside record format version this writ writes.
// Version 3 names the ledger it was recorded on, as an act does; version 2,
// which writ 0.2.0 wrote, names none and counts only where the ledger's record
// seals it. Both are signed in writ's own envelope (see [Sig]); version 1,
// signed with an SSH signature, is not read.
const AsideVersion = 3

// AsideUnboundVersion is the set-aside version from before records named
// their ledger.
const AsideUnboundVersion = 2

// RecoverNamespace is the signature namespace a recovery set-aside is signed
// under. Only a key whose signer-list line names it explicitly in
// namespaces="..." may sign one, so no key listed for any namespace, as every
// key listed before set-asides existed is, gains the power.
const RecoverNamespace = "writ-recover@v1"

// Authorities a set-aside is made under.
const (
	// Own: a signer sets aside one of its own counted grants, signed under
	// the acts' namespace by the key the list names for it. It can only take
	// away standing that key created, so it is a narrower release.
	Own = "own"
	// Recovery: the recovery key sets aside any file on the ledger but a
	// counted pin or a counted set-aside: a broken or forged file, another
	// signer's act, a release.
	Recovery = "recovery"
)

// Aside is a set-aside: a signed record that takes one file of the ledger out
// of every answer while leaving it on the branch. It names the file by its
// path and the SHA-256 of its bytes, so it covers exactly those bytes whether
// or not they parse, and a later rewrite of the path is not covered.
type Aside struct {
	V int
	// Ledger is the id of the ledger the set-aside was recorded on; one of
	// AsideUnboundVersion has none.
	Ledger    string
	Authority string
	// Target is the path of the file set aside, and TargetSHA256 the SHA-256
	// of its bytes, as sha256:<64 hex>.
	Target       string
	TargetSHA256 string
	// At is when it was recorded, in TimeFormat. It orders nothing: a
	// set-aside takes its target out whenever it was made.
	At string
	// By is the person whose decision this is, and Words and Source their
	// words and where they said them, as on an act. A tool's own set-aside
	// carries Tool, Result and Report in their place.
	By         string
	RecordedBy string
	Words      string
	Source     string
	Tool       string
	Result     string
	Report     string
}

// AsideRecord is a set-aside and its signature: the content of one file.
type AsideRecord struct {
	Aside Aside
	Sig   Sig
}

// IsTool reports a tool's set-aside of its own grant.
func (a Aside) IsTool() bool { return a.Tool != "" }

// Bound reports a set-aside that names its ledger.
func (a Aside) Bound() bool { return a.V >= AsideVersion }

// Who names who made the set-aside: the person, or the tool.
func (a Aside) Who() string {
	if a.IsTool() {
		return "tool " + a.Tool
	}
	return a.By
}

// Namespace is the signature namespace of the set-aside's authority.
func (a Aside) Namespace() string {
	if a.Authority == Recovery {
		return RecoverNamespace
	}
	return Namespace
}

func (a Aside) fields() []field {
	out := []field{
		{key: "at", str: a.At},
		{key: "authority", str: a.Authority},
	}
	if !a.IsTool() {
		out = append(out, field{key: "by", str: a.By})
	}
	if a.Bound() {
		out = append(out, field{key: "ledger", str: a.Ledger})
	}
	out = append(out, field{key: "recorded_by", str: a.RecordedBy})
	if a.IsTool() {
		out = append(out, field{key: "report", str: a.Report}, field{key: "result", str: a.Result})
	}
	out = append(out,
		field{key: "source", str: a.Source},
		field{key: "target", str: a.Target},
		field{key: "target_sha256", str: a.TargetSHA256},
	)
	if a.IsTool() {
		out = append(out, field{key: "tool", str: a.Tool})
	}
	out = append(out, field{key: "v", num: a.V, isN: true})
	if !a.IsTool() {
		out = append(out, field{key: "words", str: a.Words})
	}
	return out
}

// Canonical is the bytes that are signed and hashed into the id.
func (a Aside) Canonical() []byte {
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

// ID is the SHA-256 of the canonical bytes, lowercase hex.
func (a Aside) ID() string {
	sum := sha256.Sum256(a.Canonical())
	return hex.EncodeToString(sum[:])
}

// Path is where the set-aside's file lives on the ledger branch.
func (a Aside) Path() string { return "asides/" + a.At[:4] + "/" + a.ID() + ".json" }

// Validate reports the first way a set-aside is not well formed.
func (a Aside) Validate() error {
	if err := validBinding("set-aside", a.V, AsideVersion, AsideUnboundVersion, a.Ledger); err != nil {
		return err
	}
	switch a.Authority {
	case Own:
		if !strings.HasPrefix(a.Target, "acts/") {
			return fmt.Errorf("target %q is not an act, and a set-aside by its own authority names only an act", a.Target)
		}
	case Recovery:
		if a.IsTool() {
			return errors.New("a recovery set-aside is a person's, with their words")
		}
	default:
		return fmt.Errorf("authority %q is neither %s nor %s", a.Authority, Own, Recovery)
	}
	if err := ValidTarget(a.Target); err != nil {
		return err
	}
	if !hexHash.MatchString(a.TargetSHA256) {
		return fmt.Errorf("target_sha256 %q is not sha256:<64 hex>", a.TargetSHA256)
	}
	if t, err := time.Parse(TimeFormat, a.At); err != nil || t.Format(TimeFormat) != a.At {
		return fmt.Errorf("at %q is not an RFC 3339 UTC time in whole seconds", a.At)
	}
	if err := ValidPrincipal("recorded_by", a.RecordedBy); err != nil {
		return err
	}
	if a.IsTool() {
		if a.By != "" || a.Words != "" {
			return errors.New("a tool's set-aside carries the tool and its result, not a person or words")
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
	if a.Result != "" || a.Report != "" {
		return errors.New("a person's set-aside carries words, not a tool's result or report")
	}
	for _, f := range []struct{ name, value string }{{"by", a.By}, {"source", a.Source}} {
		if err := oneLine(f.name, f.value); err != nil {
			return err
		}
	}
	if strings.TrimSpace(a.Words) == "" {
		return errors.New("words are empty, and every set-aside carries the person's own words")
	}
	if !utf8.ValidString(a.Words) {
		return errors.New("words are not valid UTF-8")
	}
	return nil
}

// ValidTarget reports why a path cannot name a file on the ledger branch.
func ValidTarget(p string) error {
	if p == "" {
		return errors.New("target is empty")
	}
	if len(p) > 4096 || !utf8.ValidString(p) {
		return fmt.Errorf("target %q is not a path writ reads", p)
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return errors.New("target contains a control character")
		}
	}
	for part := range strings.SplitSeq(p, "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("target %q is not a path inside the ledger", p)
		}
	}
	return nil
}

// ID is the set-aside's id.
func (r AsideRecord) ID() string { return r.Aside.ID() }

// File renders the record as its file, in the one form ParseAside accepts.
func (r AsideRecord) File() []byte { return render("aside", r.Aside.fields(), r.Sig) }

// ParseAside reads one set-aside file, refusing anything that is not exactly
// the file a writer of this version would have written for this set-aside at
// this path.
func ParseAside(path string, data []byte) (AsideRecord, error) {
	var top map[string]json.RawMessage
	if err := strictDecode(data, &top); err != nil {
		return AsideRecord{}, fmt.Errorf("not a JSON object: %w", err)
	}
	if err := exactKeys("the file", top, []string{"aside", "sig"}); err != nil {
		return AsideRecord{}, err
	}
	sig, err := parseSig(top["sig"])
	if err != nil {
		return AsideRecord{}, err
	}
	var raw map[string]json.RawMessage
	if err := strictDecode(top["aside"], &raw); err != nil {
		return AsideRecord{}, fmt.Errorf("aside is not a JSON object: %w", err)
	}
	var a Aside
	strs := map[string]*string{
		"at": &a.At, "authority": &a.Authority, "recorded_by": &a.RecordedBy,
		"source": &a.Source, "target": &a.Target, "target_sha256": &a.TargetSHA256,
	}
	want := []string{"at", "authority", "recorded_by", "source", "target", "target_sha256", "v"}
	if _, tool := raw["tool"]; tool {
		strs["tool"], strs["result"], strs["report"] = &a.Tool, &a.Result, &a.Report
		want = append(want, "tool", "result", "report")
	} else {
		strs["by"], strs["words"] = &a.By, &a.Words
		want = append(want, "by", "words")
	}
	if vRaw, ok := raw["v"]; ok {
		n, err := strconv.Atoi(string(vRaw))
		if err != nil {
			return AsideRecord{}, fmt.Errorf("v is not an integer")
		}
		a.V = n
	}
	if a.Bound() {
		strs["ledger"] = &a.Ledger
		want = append(want, "ledger")
	}
	if err := exactKeys("the set-aside", raw, want); err != nil {
		return AsideRecord{}, err
	}
	for k, p := range strs {
		if err := json.Unmarshal(raw[k], p); err != nil {
			return AsideRecord{}, fmt.Errorf("%s is not a string", k)
		}
	}
	if err := a.Validate(); err != nil {
		return AsideRecord{}, err
	}
	r := AsideRecord{Aside: a, Sig: sig}
	if !bytes.Equal(r.File(), data) {
		return AsideRecord{}, fmt.Errorf("the file is not in writ's canonical form, so its bytes are not a function of its set-aside")
	}
	if path != a.Path() {
		return AsideRecord{}, fmt.Errorf("the set-aside's own path is %s", a.Path())
	}
	return r, nil
}

// FileSHA256 is how a set-aside names its target's bytes: sha256:<64 hex>.
func FileSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Describe says what a file on the ledger appears to be, for a person deciding
// whether to set it aside, and the entry it names when it reads as an act. A
// file that is not exactly a record writ wrote is read loosely, and said to
// be mangled: the entry inside it is a hint, never trusted.
func Describe(path string, data []byte) (what, entry string) {
	if r, err := Parse(path, data); err == nil {
		return actPhrase(r.Act.Verb, r.Act.Kind, r.Act.Entry, r.Act.Who(), r.Act.RecordedBy), r.Act.Entry
	}
	if p, err := ParsePin(path, data); err == nil {
		return fmt.Sprintf("a pin of binder %s, recorded by %s", p.Pin.Binder, p.Pin.RecordedBy), ""
	}
	if s, err := ParseAside(path, data); err == nil {
		return fmt.Sprintf("a set-aside of %s, by %s, recorded by %s", s.Aside.Target, s.Aside.Who(), s.Aside.RecordedBy), ""
	}
	if l, err := ParseLedger(path, data); err == nil {
		return fmt.Sprintf("the ledger record of ledger %s, sealing %d record%s, recorded by %s",
			l.Ledger.ID[:12], len(l.Ledger.Sealed), map[bool]string{true: "", false: "s"}[len(l.Ledger.Sealed) == 1], l.Ledger.RecordedBy), ""
	}
	var loose struct {
		Act map[string]any `json:"act"`
	}
	if json.Unmarshal(data, &loose) == nil && loose.Act != nil {
		str := func(k string) string { s, _ := loose.Act[k].(string); return s }
		who := str("by")
		if t := str("tool"); t != "" {
			who = "tool " + t
		}
		if who == "" {
			who = "nobody named"
		}
		e := str("entry")
		if e == "" {
			e = "no entry named"
		}
		return "not a record writ wrote; it reads as " + actPhrase(str("verb"), str("kind"), e, who, str("recorded_by")), str("entry")
	}
	return "not a record writ reads", ""
}

// IsRelease reports whether Describe's phrase is a release's.
func IsRelease(what string) bool { return strings.Contains(what, "a release of ") }

func actPhrase(verb, kind, entry, who, recordedBy string) string {
	noun := map[string]string{Approve: "an approval", Ratify: "a ratification", Release: "a release"}[verb]
	if noun == "" {
		noun = map[string]string{Grant: "a grant", Retire: "a release"}[kind]
	}
	if noun == "" {
		noun = "an act"
	}
	if recordedBy == "" {
		recordedBy = "nobody named"
	}
	return fmt.Sprintf("%s of %s by %s, recorded by %s", noun, entry, who, recordedBy)
}
