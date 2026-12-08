// Package signers reads writ's signer list: who may sign what, one line per
// key and principals,
//
//	principals [options] <alg> <base64 SPKI DER>
//
// where alg is writ's name for the key's algorithm (see [sig.Algorithm]) and
// the key is the DER of its X.509 SubjectPublicKeyInfo, in standard base64.
// Lines that are blank or start with # are ignored. For example:
//
//	trusted-agent                                      ml-dsa-65         MIIHsjALBglg...
//	ledger-recovery namespaces="writ-recover@v1"       slh-dsa-sha2-128s MDAwCwYJYIZI...
//	trusted-agent   retired="trusted-agent-k1.records" ml-dsa-65         MIIHsjALBglg...
//
// Principals are exact names, separated by commas, with no patterns. Two
// options are read, and every other is refused rather than ignored, so a list
// that relies on one fails loudly instead of being read as something looser
// than it says:
//
//   - namespaces="..." lists the namespaces the key may sign under, as
//     patterns; a line without it lists the key for any namespace.
//   - retired="<file>" retires the key: it counts only for the records the
//     file beside the list names (see [Retirement]).
//
// Keys are compared by fingerprint. A key whose algorithm writ trusts only for
// a retired key's records ([sig.RetiredOnly]) must be retired on the list, or
// the list is refused.
package signers

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pbleisch/writ/internal/sig"
)

// Signers is a signer list.
type Signers struct {
	entries []signer
	// retired are the retired keys' record sets, by fingerprint.
	retired map[string]*Retirement
}

type signer struct {
	principals []string
	namespaces []string // patterns; empty means any
	key        sig.PublicKey
	fp         string // key's fingerprint
	retired    string // the record set file a retired line names
	line       int
}

// RetiredOption is the signer-list option that retires a key.
const RetiredOption = "retired"

// NamespacesOption is the signer-list option that limits the namespaces a key
// may sign under.
const NamespacesOption = "namespaces"

// Retirement is a retired key and its frozen record set: the ledger paths of
// the records it signed that still count, listed at a verified ledger tip by
// writ retire-key. A record the key signs counts only at one of these paths. A
// path is the hash of the record's content, so a record made later, whatever
// time it claims, is never on the list.
type Retirement struct {
	Key sig.PublicKey
	// File is the record set's file as the signer list names it, relative to
	// the list's directory.
	File string
	// Paths are the records, sorted.
	Paths []string
	set   map[string]bool
}

// Holds reports whether the record at path is in the set.
func (r *Retirement) Holds(path string) bool { return r.set[path] }

// LoadSigners reads a signer-list file. A retired line's record set is read
// from the file it names in the list's own directory.
func LoadSigners(file string) (*Signers, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	s, err := ParseSignersIn(data, os.DirFS(filepath.Dir(file)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return s, nil
}

// ParseSigners reads signer-list text with no directory beside it, so a
// retired line, whose record set is a file beside the list, is refused.
func ParseSigners(data []byte) (*Signers, error) { return ParseSignersIn(data, nil) }

// ParseSignersIn reads signer-list text whose retired lines name record sets
// in dir.
func ParseSignersIn(data []byte, dir fs.FS) (*Signers, error) {
	out := &Signers{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		e, err := parseLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		e.line = n
		out.entries = append(out.entries, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out.entries) == 0 {
		return nil, errors.New("lists no signers")
	}
	if err := out.loadRetired(dir); err != nil {
		return nil, err
	}
	if err := out.checkAlgorithms(); err != nil {
		return nil, err
	}
	return out, nil
}

// loadRetired reads the record set of every retired key. A key is retired
// as a whole: every line that lists it must retire it, naming one file, so no
// line can count it in full beside another that limits it.
func (s *Signers) loadRetired(dir fs.FS) error {
	byKey := map[string][]signer{}
	var order []string
	for _, e := range s.entries {
		if _, seen := byKey[e.fp]; !seen {
			order = append(order, e.fp)
		}
		byKey[e.fp] = append(byKey[e.fp], e)
	}
	sets := map[string][]string{}
	for _, fp := range order {
		lines := byKey[fp]
		first := slices.IndexFunc(lines, func(e signer) bool { return e.retired != "" })
		if first < 0 {
			continue
		}
		r := lines[first]
		for _, e := range lines {
			switch {
			case e.retired == "":
				return fmt.Errorf("line %d retires key %s, and line %d lists it without %s; a retired key is retired on every line that lists it", r.line, fp, e.line, RetiredOption)
			case e.retired != r.retired:
				return fmt.Errorf("lines %d and %d retire key %s with different record sets, %s and %s; a retired key has one", r.line, e.line, fp, r.retired, e.retired)
			}
		}
		if dir == nil {
			return fmt.Errorf("line %d retires key %s, and a list read from no directory has no record set %s beside it", r.line, fp, r.retired)
		}
		paths, ok := sets[r.retired]
		if !ok {
			data, err := fs.ReadFile(dir, r.retired)
			if err != nil {
				return fmt.Errorf("line %d: the record set of retired key %s: %w", r.line, fp, err)
			}
			if paths, err = ParseRecordSet(data); err != nil {
				return fmt.Errorf("line %d: the record set %s: %w", r.line, r.retired, err)
			}
			sets[r.retired] = paths
		}
		ret := &Retirement{Key: r.key, File: r.retired, Paths: paths, set: map[string]bool{}}
		for _, p := range paths {
			ret.set[p] = true
		}
		if s.retired == nil {
			s.retired = map[string]*Retirement{}
		}
		s.retired[fp] = ret
	}
	return nil
}

// checkAlgorithms refuses a list that holds an unretired key of an algorithm
// writ no longer trusts for new signatures. Its signatures count only for a
// retired key's record set, so a list that counts the key in full is not one
// writ can read: the list must retire the key or drop it.
func (s *Signers) checkAlgorithms() error {
	for _, e := range s.entries {
		alg := e.key.Algorithm()
		if alg.Status() == sig.Current || s.retired[e.fp] != nil {
			continue
		}
		return fmt.Errorf("line %d lists key %s of %s, which is %s: writ no longer trusts it for new signatures; retire the key with %s=\"<record set>\" or remove the line", e.line, e.fp, alg, alg.Status(), RetiredOption)
	}
	return nil
}

// ParseRecordSet reads a retired key's record set: one ledger path per line,
// with blank lines and lines starting with # ignored. A path is a clean
// relative path with no spaces; whether it is a record on the ledger is the
// reader's question. The paths come back sorted, and a path listed twice is
// refused.
func ParseRecordSet(data []byte) ([]string, error) {
	var out []string
	seen := map[string]int{}
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.ContainsAny(line, " \t") || !fs.ValidPath(line) || line == "." {
			return nil, fmt.Errorf("line %d: %q is not a ledger path", n+1, line)
		}
		if at, dup := seen[line]; dup {
			return nil, fmt.Errorf("line %d lists %s again (first on line %d)", n+1, line, at)
		}
		seen[line] = n + 1
		out = append(out, line)
	}
	slices.Sort(out)
	return out, nil
}

// FormatRecordSet writes a record set as ParseRecordSet reads it, after the
// comment lines head (each written with a leading "# ").
func FormatRecordSet(head []string, paths []string) []byte {
	var b bytes.Buffer
	for _, h := range head {
		b.WriteString("# " + h + "\n")
	}
	sorted := slices.Clone(paths)
	slices.Sort(sorted)
	for _, p := range sorted {
		b.WriteString(p + "\n")
	}
	return b.Bytes()
}

// Retired is key's retirement, or nil when the list does not retire it.
func (s *Signers) Retired(key sig.PublicKey) *Retirement {
	return s.retired[key.Fingerprint()]
}

// Retirements are every retired key's record set, in the order the list
// first names each key.
func (s *Signers) Retirements() []*Retirement {
	var out []*Retirement
	seen := map[string]bool{}
	for _, e := range s.entries {
		if r, ok := s.retired[e.fp]; ok && !seen[e.fp] {
			seen[e.fp] = true
			out = append(out, r)
		}
	}
	return out
}

// RetiredLines are the signer-list lines that would retire key with the
// record set file: each line that lists it now, with retired= added after its
// namespaces.
func (s *Signers) RetiredLines(key sig.PublicKey, file string) []string {
	fp := key.Fingerprint()
	var out []string
	for _, e := range s.entries {
		if e.fp != fp {
			continue
		}
		var opts []string
		if len(e.namespaces) > 0 {
			opts = append(opts, NamespacesOption+`="`+strings.Join(e.namespaces, ",")+`"`)
		}
		opts = append(opts, RetiredOption+`="`+file+`"`)
		out = append(out, strings.Join(e.principals, ",")+" "+strings.Join(opts, ",")+" "+KeyText(e.key))
	}
	return out
}

// KeyText is key as a signer-list line spells it: its algorithm and its
// SPKI DER in standard base64, separated by a space.
func KeyText(key sig.PublicKey) string {
	return string(key.Algorithm()) + " " + base64.StdEncoding.EncodeToString(key.SPKI())
}

// Key is the listed key with the fingerprint, if the list holds one.
func (s *Signers) Key(fingerprint string) (sig.PublicKey, bool) {
	for _, e := range s.entries {
		if e.fp == fingerprint {
			return e.key, true
		}
	}
	return sig.PublicKey{}, false
}

// openSSHKeyType reports whether field names an OpenSSH key type, as an
// allowed_signers line from writ 0.1 spells one.
func openSSHKeyType(field string) bool {
	for _, p := range []string{"ssh-", "sk-", "ecdsa-"} {
		if strings.HasPrefix(field, p) {
			return true
		}
	}
	return false
}

func parseLine(line string) (signer, error) {
	fields, err := splitFields(line)
	if err != nil {
		return signer{}, err
	}
	for _, f := range fields[1:min(3, len(fields))] {
		if openSSHKeyType(f) {
			return signer{}, fmt.Errorf("%s is an OpenSSH key type: writ 0.2 reads its own signer-list format, principals [options] <alg> <base64 key>; see README \"Signer list\"", f)
		}
	}
	// The field after the principals is the algorithm when it names one, and
	// otherwise the options, unless the line is too short to have options.
	const shape = "a line is principals [options] <alg> <base64 key>"
	var opts, algText, keyText string
	var extra []string
	_, algErr := sig.ParseAlgorithm(fields[min(1, len(fields)-1)])
	switch {
	case len(fields) == 1:
		return signer{}, errors.New("no key after the principals")
	case len(fields) >= 3 && algErr == nil:
		algText, keyText, extra = fields[1], fields[2], fields[3:]
	case len(fields) >= 4:
		opts, algText, keyText, extra = fields[1], fields[2], fields[3], fields[4:]
	case len(fields) == 3 && !strings.Contains(fields[1], "="):
		algText, keyText = fields[1], fields[2]
	default:
		return signer{}, errors.New(shape + "; this one has no algorithm or no key")
	}
	if len(extra) > 0 {
		return signer{}, fmt.Errorf("%s; this one has %d more fields after the key", shape, len(extra))
	}

	var e signer
	principals := fields[0]
	if strings.HasPrefix(principals, `"`) {
		if len(principals) < 2 || !strings.HasSuffix(principals, `"`) {
			return signer{}, errors.New("principals: a quoted list is one quoted field")
		}
		principals = principals[1 : len(principals)-1]
	}
	if strings.Contains(principals, `"`) {
		return signer{}, errors.New("principals: a quote inside the list")
	}
	for p := range strings.SplitSeq(principals, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.ContainsAny(p, "*?!") {
			return signer{}, fmt.Errorf("principal %q is a pattern, and writ reads exact names only", p)
		}
		e.principals = append(e.principals, p)
	}
	if len(e.principals) == 0 {
		return signer{}, errors.New("names no principal")
	}

	alg, err := sig.ParseAlgorithm(algText)
	if err != nil {
		return signer{}, err
	}
	der, err := base64.StdEncoding.Strict().DecodeString(keyText)
	if err != nil || base64.StdEncoding.EncodeToString(der) != keyText {
		return signer{}, errors.New("key: not standard base64")
	}
	key, err := sig.ParseSPKI(der)
	if err != nil {
		return signer{}, err
	}
	if key.Algorithm() != alg {
		return signer{}, fmt.Errorf("the line says %s, and its key is a %s key", alg, key.Algorithm())
	}
	e.key, e.fp = key, key.Fingerprint()

	if opts != "" {
		if err := e.parseOptions(opts); err != nil {
			return signer{}, err
		}
	}
	return e, nil
}

// parseOptions reads the options field: options separated by commas, each
// name="value".
func (e *signer) parseOptions(field string) error {
	seen := map[string]bool{}
	for _, opt := range splitOptions(field) {
		name, value, hasValue := strings.Cut(opt, "=")
		if name != NamespacesOption && name != RetiredOption {
			return fmt.Errorf("option %q is not supported by writ", name)
		}
		if seen[name] {
			return fmt.Errorf("option %s is given twice", name)
		}
		seen[name] = true
		if !hasValue || len(value) < 2 || !strings.HasPrefix(value, `"`) || !strings.HasSuffix(value, `"`) {
			return fmt.Errorf(`option %s takes a quoted value: %s="..."`, name, name)
		}
		value = value[1 : len(value)-1]
		switch name {
		case NamespacesOption:
			for ns := range strings.SplitSeq(value, ",") {
				if ns = strings.TrimSpace(ns); ns != "" {
					if strings.HasPrefix(ns, "!") {
						return fmt.Errorf("negated namespace %q is not supported", ns)
					}
					e.namespaces = append(e.namespaces, ns)
				}
			}
		case RetiredOption:
			if value == "" || !fs.ValidPath(value) || value == "." || strings.ContainsAny(value, ", \t") {
				return fmt.Errorf("%s=%q does not name a file beside the signer list (a relative path, with no .. and no commas or spaces)", RetiredOption, value)
			}
			e.retired = value
		}
	}
	return nil
}

// splitFields splits a line at runs of spaces and tabs outside double quotes.
func splitFields(line string) ([]string, error) {
	var out []string
	var cur strings.Builder
	quoted, inField := false, false
	for _, r := range line {
		switch {
		case r == '"':
			quoted = !quoted
			cur.WriteRune(r)
			inField = true
		case !quoted && (r == ' ' || r == '\t'):
			if inField {
				out = append(out, cur.String())
				cur.Reset()
				inField = false
			}
		default:
			cur.WriteRune(r)
			inField = true
		}
	}
	if quoted {
		return nil, errors.New("an unterminated quote")
	}
	if inField {
		out = append(out, cur.String())
	}
	return out, nil
}

// splitOptions splits an options field at commas outside double quotes.
func splitOptions(field string) []string {
	var out []string
	quoted, start := false, 0
	for i, r := range field {
		switch {
		case r == '"':
			quoted = !quoted
		case r == ',' && !quoted:
			out = append(out, field[start:i])
			start = i + 1
		}
	}
	return append(out, field[start:])
}

// Check says whether key is listed for principal under namespace. It does not
// verify a signature; [sig.Verify] does.
func (s *Signers) Check(key sig.PublicKey, principal, namespace string) error {
	return s.check(key, principal, namespace, false)
}

// CheckExplicit is Check for a namespace a line must name itself, exactly: a
// line with no namespaces= option, which lists the key for any namespace, does
// not qualify, and neither does a pattern. A power added to the list after
// keys were listed for any namespace is given only by a line that says so.
func (s *Signers) CheckExplicit(key sig.PublicKey, principal, namespace string) error {
	return s.check(key, principal, namespace, true)
}

// ExplicitPrincipals are the principals key is listed under on a line that
// names namespace explicitly, as CheckExplicit reads one.
func (s *Signers) ExplicitPrincipals(key sig.PublicKey, namespace string) []string {
	fp := key.Fingerprint()
	var out []string
	for _, e := range s.entries {
		if e.fp == fp && slices.Contains(e.namespaces, namespace) {
			for _, p := range e.principals {
				if !slices.Contains(out, p) {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func (s *Signers) check(key sig.PublicKey, principal, namespace string, explicit bool) error {
	fp := key.Fingerprint()
	keyListed := false
	var nsErr error
	for _, e := range s.entries {
		if e.fp != fp {
			continue
		}
		keyListed = true
		if !slices.Contains(e.principals, principal) {
			continue
		}
		switch {
		case explicit && !slices.Contains(e.namespaces, namespace):
			nsErr = fmt.Errorf("key %s is listed for %s but not for namespace %s by name (namespaces=\"%s\")", fp, principal, namespace, namespace)
		case !nsAllowed(e.namespaces, namespace):
			nsErr = fmt.Errorf("key %s is listed for %s but not for namespace %s", fp, principal, namespace)
		default:
			return nil
		}
	}
	switch {
	case nsErr != nil:
		return nsErr
	case keyListed:
		return fmt.Errorf("key %s is on the signer list but not for %s", fp, principal)
	}
	return fmt.Errorf("key %s is not on the signer list", fp)
}

// Lists reports whether key is listed for principal at all.
func (s *Signers) Lists(key sig.PublicKey, principal string) bool {
	fp := key.Fingerprint()
	for _, e := range s.entries {
		if e.fp == fp && slices.Contains(e.principals, principal) {
			return true
		}
	}
	return false
}

// Names reports whether the list names principal on any line.
func (s *Signers) Names(principal string) bool {
	for _, e := range s.entries {
		if slices.Contains(e.principals, principal) {
			return true
		}
	}
	return false
}

// Holds reports whether key is on the list at all, for any principal.
func (s *Signers) Holds(key sig.PublicKey) bool {
	_, ok := s.Key(key.Fingerprint())
	return ok
}

func nsAllowed(patterns []string, ns string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		if ok, err := path.Match(p, ns); err == nil && ok {
			return true
		}
	}
	return false
}
