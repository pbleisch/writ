package sshsig

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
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
type Signers struct {
	entries []signer
}

type signer struct {
	principals []string
	namespaces []string // patterns; empty means any
	key        ssh.PublicKey
	line       int
}

// LoadSigners reads an allowed-signers file.
func LoadSigners(file string) (*Signers, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	s, err := ParseSigners(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return s, nil
}

// ParseSigners reads allowed-signers text.
func ParseSigners(data []byte) (*Signers, error) {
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
	return out, nil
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
