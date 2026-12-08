package sshsig

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Signers is a list of who may sign what, in ssh-keygen's allowed_signers
// format (ssh-keygen(1), "ALLOWED SIGNERS"):
//
//	principals [options] keytype base64-key [comment]
//
// writ reads the subset an act list needs and refuses the rest rather than
// ignoring it: principals are exact names (no patterns), and the one option
// read is namespaces="...". cert-authority, valid-after and valid-before are
// refused, so a list that relies on them fails loudly instead of being read as
// something looser than it says.
//
// writ adds one option of its own, writ-retired="<file>", which ssh-keygen
// refuses: the key is retired, and counts only for the records the file
// beside the list names (see Retirement). A reader that does not know the
// option refuses the list, so no reader counts a retired key in full.
type Signers struct {
	entries []signer
	// retired are the retired keys' record sets, by marshalled key.
	retired map[string]*Retirement
}

type signer struct {
	principals []string
	namespaces []string // patterns; empty means any
	key        ssh.PublicKey
	retired    string // the record set file a retired line names
	line       int
}

// RetiredOption is the signer-list option that retires a key.
const RetiredOption = "writ-retired"

// Retirement is a retired key and its frozen record set: the ledger paths of
// the records it signed that still count, listed at a verified ledger tip by
// writ retire-key. A record the key signs counts only at one of these paths. A
// path is the hash of the record's content, so a record made later, whatever
// time it claims, is never on the list.
type Retirement struct {
	Key ssh.PublicKey
	// File is the record set's file as the signer list names it, relative to
	// the list's directory.
	File string
	// Paths are the records, sorted.
	Paths []string
	set   map[string]bool
}

// Holds reports whether the record at path is in the set.
func (r *Retirement) Holds(path string) bool { return r.set[path] }

// LoadSigners reads an allowed-signers file. A retired line's record set is
// read from the file it names in the list's own directory.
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

// ParseSigners reads allowed-signers text with no directory beside it, so a
// retired line, whose record set is a file beside the list, is refused.
func ParseSigners(data []byte) (*Signers, error) { return ParseSignersIn(data, nil) }

// ParseSignersIn reads allowed-signers text whose retired lines name record
// sets in dir.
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
	return out, nil
}

// loadRetired reads the record set of every retired key. A key is retired
// as a whole: every line that lists it must retire it, naming one file, so no
// line can count it in full beside another that limits it.
func (s *Signers) loadRetired(dir fs.FS) error {
	byKey := map[string][]signer{}
	var order []string
	for _, e := range s.entries {
		k := string(e.key.Marshal())
		if _, seen := byKey[k]; !seen {
			order = append(order, k)
		}
		byKey[k] = append(byKey[k], e)
	}
	sets := map[string][]string{}
	for _, k := range order {
		lines := byKey[k]
		first := slices.IndexFunc(lines, func(e signer) bool { return e.retired != "" })
		if first < 0 {
			continue
		}
		r := lines[first]
		for _, e := range lines {
			switch {
			case e.retired == "":
				return fmt.Errorf("line %d retires key %s, and line %d lists it without %s; a retired key is retired on every line that lists it", r.line, Fingerprint(r.key), e.line, RetiredOption)
			case e.retired != r.retired:
				return fmt.Errorf("lines %d and %d retire key %s with different record sets, %s and %s; a retired key has one", r.line, e.line, Fingerprint(r.key), r.retired, e.retired)
			}
		}
		if dir == nil {
			return fmt.Errorf("line %d retires key %s, and a list read from no directory has no record set %s beside it", r.line, Fingerprint(r.key), r.retired)
		}
		paths, ok := sets[r.retired]
		if !ok {
			data, err := fs.ReadFile(dir, r.retired)
			if err != nil {
				return fmt.Errorf("line %d: the record set of retired key %s: %w", r.line, Fingerprint(r.key), err)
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
		s.retired[k] = ret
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
func (s *Signers) Retired(key ssh.PublicKey) *Retirement {
	return s.retired[string(key.Marshal())]
}

// Retirements are every retired key's record set, in the order the list
// first names each key.
func (s *Signers) Retirements() []*Retirement {
	var out []*Retirement
	seen := map[string]bool{}
	for _, e := range s.entries {
		k := string(e.key.Marshal())
		if r, ok := s.retired[k]; ok && !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}

// RetiredLines are the signer-list lines that would retire key with the
// record set file: each line that lists it now, with writ-retired added after
// its namespaces. The key's comment is not kept.
func (s *Signers) RetiredLines(key ssh.PublicKey, file string) []string {
	want := key.Marshal()
	var out []string
	for _, e := range s.entries {
		if !bytes.Equal(e.key.Marshal(), want) {
			continue
		}
		var opts []string
		if len(e.namespaces) > 0 {
			opts = append(opts, `namespaces="`+strings.Join(e.namespaces, ",")+`"`)
		}
		opts = append(opts, RetiredOption+`="`+file+`"`)
		keyText := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(e.key)))
		out = append(out, strings.Join(e.principals, ",")+" "+strings.Join(opts, ",")+" "+keyText)
	}
	return out
}

func parseLine(line string) (signer, error) {
	var principals, rest string
	if strings.HasPrefix(line, `"`) {
		end := strings.Index(line[1:], `"`)
		if end < 0 {
			return signer{}, errors.New("unterminated quoted principals")
		}
		principals, rest = line[1:end+1], line[end+2:]
	} else {
		var ok bool
		principals, rest, ok = strings.Cut(line, " ")
		if !ok {
			principals, rest, ok = strings.Cut(line, "\t")
		}
		if !ok {
			return signer{}, errors.New("no key after the principals")
		}
	}
	var e signer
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

	key, _, options, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(rest)))
	if err != nil {
		return signer{}, fmt.Errorf("key: %w", err)
	}
	if _, isCert := key.(*ssh.Certificate); isCert {
		return signer{}, errors.New("certificates are not supported; list the signing key itself")
	}
	e.key = key
	for _, opt := range options {
		name, value, _ := strings.Cut(opt, "=")
		switch strings.ToLower(name) {
		case "namespaces":
			value = strings.Trim(value, `"`)
			for ns := range strings.SplitSeq(value, ",") {
				if ns = strings.TrimSpace(ns); ns != "" {
					if strings.HasPrefix(ns, "!") {
						return signer{}, fmt.Errorf("negated namespace %q is not supported", ns)
					}
					e.namespaces = append(e.namespaces, ns)
				}
			}
		case RetiredOption:
			value = strings.Trim(value, `"`)
			if value == "" || !fs.ValidPath(value) || value == "." || strings.ContainsAny(value, ", \t") {
				return signer{}, fmt.Errorf("%s=%q does not name a file beside the signer list (a relative path, with no .. and no commas or spaces)", RetiredOption, value)
			}
			e.retired = value
		default:
			return signer{}, fmt.Errorf("option %q is not supported by writ", name)
		}
	}
	return e, nil
}

// Check says whether sig's key is listed for principal under namespace. It
// does not verify the signature; Signature.Verify does.
func (s *Signers) Check(sig *Signature, principal, namespace string) error {
	return s.check(sig, principal, namespace, false)
}

// CheckExplicit is Check for a namespace a line must name itself, exactly: a
// line with no namespaces= option, which ssh-keygen reads as any namespace,
// does not qualify, and neither does a pattern. A power added to the list
// after keys were listed for any namespace is given only by a line that says
// so.
func (s *Signers) CheckExplicit(sig *Signature, principal, namespace string) error {
	return s.check(sig, principal, namespace, true)
}

// ExplicitPrincipals are the principals key is listed under on a line that
// names namespace explicitly, as CheckExplicit reads one.
func (s *Signers) ExplicitPrincipals(key ssh.PublicKey, namespace string) []string {
	want := key.Marshal()
	var out []string
	for _, e := range s.entries {
		if bytes.Equal(e.key.Marshal(), want) && slices.Contains(e.namespaces, namespace) {
			for _, p := range e.principals {
				if !slices.Contains(out, p) {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func (s *Signers) check(sig *Signature, principal, namespace string, explicit bool) error {
	want := sig.PublicKey.Marshal()
	keyListed := false
	var nsErr error
	for _, e := range s.entries {
		if !bytes.Equal(e.key.Marshal(), want) {
			continue
		}
		keyListed = true
		if !slices.Contains(e.principals, principal) {
			continue
		}
		switch {
		case explicit && !slices.Contains(e.namespaces, namespace):
			nsErr = fmt.Errorf("key %s is listed for %s but not for namespace %s by name (namespaces=\"%s\")", Fingerprint(sig.PublicKey), principal, namespace, namespace)
		case !nsAllowed(e.namespaces, namespace):
			nsErr = fmt.Errorf("key %s is listed for %s but not for namespace %s", Fingerprint(sig.PublicKey), principal, namespace)
		default:
			return nil
		}
	}
	switch {
	case nsErr != nil:
		return nsErr
	case keyListed:
		return fmt.Errorf("key %s is on the signer list but not for %s", Fingerprint(sig.PublicKey), principal)
	}
	return fmt.Errorf("key %s is not on the signer list", Fingerprint(sig.PublicKey))
}

// Lists reports whether key is listed for principal at all.
func (s *Signers) Lists(key ssh.PublicKey, principal string) bool {
	want := key.Marshal()
	for _, e := range s.entries {
		if bytes.Equal(e.key.Marshal(), want) && slices.Contains(e.principals, principal) {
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
func (s *Signers) Holds(key ssh.PublicKey) bool {
	want := key.Marshal()
	for _, e := range s.entries {
		if bytes.Equal(e.key.Marshal(), want) {
			return true
		}
	}
	return false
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
