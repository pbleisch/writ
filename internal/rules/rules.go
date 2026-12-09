// Package rules reads a gate's signer rules: whose acts count, on which
// kinds, and which signers are tools.
//
// The rules live with the gate, beside its signer list, never on the ledger:
// a rule the ledger held would be signed by a key the rule constrains. The
// file is lines of a keyword and whitespace-separated values:
//
//	kind     <kind> <principal>...   the signers whose acts count on that kind
//	default  <principal>...          the signers for every kind no kind line names
//	tool     <principal>...          these signers are tools
//	pin      <principal>...          the signers whose binder pins count
//
// A line starting with # is a comment. A kind's own line replaces default for
// it, so each key vouches only for what it owns. Without a pin line, a pin
// counts from any principal the rules name that is not a tool. Every other
// keyword, a kind named twice, a second default or pin line, a tool given no
// kind and a tool that pins are refused rather than read as something looser.
package rules

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/ids"
)

// Rules are a gate's signer rules.
type Rules struct {
	kinds    map[string][]string
	fallback []string
	tools    map[string]bool
	// pinners are the principals whose pins count, when pinLine is set.
	pinners []string
	pinLine bool
}

// Load reads a rules file.
func Load(file string) (*Rules, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	r, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return r, nil
}

// Parse reads rules text.
func Parse(data []byte) (*Rules, error) {
	r := &Rules{kinds: map[string][]string{}, tools: map[string]bool{}}
	seenDefault := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if err := r.line(f, &seenDefault); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(r.kinds) == 0 && !seenDefault {
		return nil, errors.New("names no kind and no default, so no act could count")
	}
	for p := range r.tools {
		if !r.Names(p) {
			return nil, fmt.Errorf("declares %s a tool and gives it no kind to sign", p)
		}
		if slices.Contains(r.pinners, p) {
			return nil, fmt.Errorf("lets %s pin, and a tool never pins a binder", p)
		}
	}
	return r, nil
}

func (r *Rules) line(f []string, seenDefault *bool) error {
	switch f[0] {
	case "kind":
		if len(f) < 3 {
			return errors.New("kind needs a kind and at least one principal")
		}
		kind := f[1]
		if err := ids.Check(kind + ":x"); err != nil || strings.Contains(kind, ":") {
			return fmt.Errorf("%q is not a kind", kind)
		}
		if _, dup := r.kinds[kind]; dup {
			return fmt.Errorf("kind %s is named twice", kind)
		}
		ps, err := principals(f[2:])
		if err != nil {
			return err
		}
		r.kinds[kind] = ps
	case "default":
		if *seenDefault {
			return errors.New("a second default")
		}
		if len(f) < 2 {
			return errors.New("default needs at least one principal")
		}
		ps, err := principals(f[1:])
		if err != nil {
			return err
		}
		r.fallback, *seenDefault = ps, true
	case "pin":
		if r.pinLine {
			return errors.New("a second pin line")
		}
		if len(f) < 2 {
			return errors.New("pin needs at least one principal")
		}
		ps, err := principals(f[1:])
		if err != nil {
			return err
		}
		r.pinners, r.pinLine = ps, true
	case "tool":
		if len(f) < 2 {
			return errors.New("tool needs at least one principal")
		}
		ps, err := principals(f[1:])
		if err != nil {
			return err
		}
		for _, p := range ps {
			r.tools[p] = true
		}
	default:
		return fmt.Errorf("unknown keyword %q: a line is kind, default, tool or pin", f[0])
	}
	return nil
}

func principals(names []string) ([]string, error) {
	var out []string
	for _, p := range names {
		if err := act.ValidPrincipal("principal", p); err != nil {
			return nil, err
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// Signers are the principals whose acts count on entries of a kind.
func (r *Rules) Signers(kind string) []string {
	if ps, ok := r.kinds[kind]; ok {
		return ps
	}
	return r.fallback
}

// Allows reports whether principal's acts count on entries of kind.
func (r *Rules) Allows(principal, kind string) bool {
	return slices.Contains(r.Signers(kind), principal)
}

// IsTool reports a principal the rules declare a tool.
func (r *Rules) IsTool(principal string) bool { return r.tools[principal] }

// Names reports whether the rules give principal any kind to sign.
func (r *Rules) Names(principal string) bool {
	if slices.Contains(r.fallback, principal) {
		return true
	}
	for _, ps := range r.kinds {
		if slices.Contains(ps, principal) {
			return true
		}
	}
	return false
}

// Principals are every principal the rules name, pinners included, sorted.
func (r *Rules) Principals() []string {
	seen := map[string]bool{}
	for _, p := range append(slices.Clone(r.fallback), r.pinners...) {
		seen[p] = true
	}
	for _, ps := range r.kinds {
		for _, p := range ps {
			seen[p] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Admit says why the rules do not count an act, or "" when they do. A tool's
// act counts only from a principal declared a tool, a person's act only from
// one that is not, and either only on a kind in its principal's remit.
func (r *Rules) Admit(a act.Act) string {
	p := a.RecordedBy
	switch {
	case !r.Names(p):
		return fmt.Sprintf("the signer rules give %s no kind to sign", p)
	case a.IsTool() && !r.IsTool(p):
		return fmt.Sprintf("a tool's act, and the signer rules do not declare %s a tool", p)
	case !a.IsTool() && r.IsTool(p):
		return fmt.Sprintf("%s is a tool, and a tool's act carries its result, not a person's words", p)
	}
	if kind := ids.Kind(a.Entry); !r.Allows(p, kind) {
		return fmt.Sprintf("the signer rules do not let %s sign %s", p, kind)
	}
	return ""
}

// AdmitPin says why the rules do not count a pin, or "" when they do: a pin
// counts from a principal on the pin line, or without one, from a principal
// the rules name and do not declare a tool. A tool vouches for content; it
// never chooses how content is hashed.
func (r *Rules) AdmitPin(p act.Pin) string { return r.AdmitPinner(p.RecordedBy) }

// AdmitPinner says why the rules do not count a pin or a ledger record from
// principal, or "" when they do. Each says something about the whole ledger,
// how its entries are hashed or which ledger it is, so the same principals
// may make both.
func (r *Rules) AdmitPinner(principal string) string {
	switch {
	case r.pinLine && !slices.Contains(r.pinners, principal):
		return fmt.Sprintf("the signer rules do not let %s pin a binder", principal)
	case r.pinLine:
		return ""
	case !r.Names(principal):
		return fmt.Sprintf("the signer rules give %s no kind to sign", principal)
	case r.IsTool(principal):
		return fmt.Sprintf("%s is a tool, and a tool does not pin a binder", principal)
	}
	return ""
}
