// Package binder is the seam between writ and a corpus. A binder answers one
// question: for this entry id at this commit, what is its binding hash, why
// can it not be bound, or does no such entry exist. writ keeps everything
// about authority (acts, signatures, the ledger branch, standing); everything
// about what an entry is and which of its bytes bind belongs to the binder.
//
// A binder is the built-in corpus binder (corpus@1) or an executable named
// writ-binder-<name> on PATH that speaks the protocol in protocol.go. Either
// way writ holds it to the same contract: it names itself as the ledger's pin
// names it, its ids pass writ's syntax (package ids), its hashes are
// sha256:<64 hex>, and it reads the commit's objects, never a working tree.
package binder

import (
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/pbleisch/writ/internal/ids"
)

// Item is one entry a binder knows at a commit: either its binding hash, or
// why it cannot be bound.
type Item struct {
	// ID is "kind:slug".
	ID string `json:"id"`
	// Path is where the entry lives, for a person. A diagnostic, never an
	// identity.
	Path string `json:"path"`
	// Hash is the binding hash, "sha256:<64 hex>". Empty when Unbindable says
	// why there is none.
	Hash string `json:"hash,omitempty"`
	// Unbindable is why the entry cannot be granted: a hash over nothing
	// would survive every edit.
	Unbindable string `json:"unbindable,omitempty"`
}

// Bound reports whether the item has a hash.
func (it Item) Bound() bool { return it.Hash != "" }

// Problem is something the binder skipped or could not read, which is not an
// entry. It never stops a read.
type Problem struct {
	Problem string `json:"problem"`
	Detail  string `json:"detail"`
}

func (p Problem) String() string { return p.Problem + ": " + p.Detail }

// Listing is every entry a binder knows at one commit.
type Listing struct {
	Items    []Item
	Problems []Problem
}

// Get returns the item with exactly this id.
func (l *Listing) Get(id string) (*Item, bool) {
	for i := range l.Items {
		if l.Items[i].ID == id {
			return &l.Items[i], true
		}
	}
	return nil, false
}

// Binder is what writ asks. gitDir is a git directory and commit a full
// commit id in it; a binder reads that commit's objects and nothing else, and
// answers the same way every time.
type Binder interface {
	// Describe names the binder: its name and the version of its rules.
	Describe() (ids.Binder, error)
	// List returns every entry at the commit.
	List(gitDir, commit string) (*Listing, error)
	// Bind answers for one id, or returns a *NoEntryError.
	Bind(gitDir, commit, id string) (*Item, error)
}

// ErrNoEntry is an id the binder does not hold at the commit.
var ErrNoEntry = errors.New("no such entry")

// NoEntryError says which id was not found.
type NoEntryError struct{ ID string }

func (e *NoEntryError) Error() string { return "no entry " + e.ID }

// Unwrap makes errors.Is(err, ErrNoEntry) true.
func (e *NoEntryError) Unwrap() error { return ErrNoEntry }

// Lookup resolves an entry a person typed against a listing: an exact id, or
// a bare slug when exactly one kind answers to it.
func Lookup(l *Listing, ref string) (*Item, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("no entry named")
	}
	if it, ok := l.Get(ref); ok {
		return it, nil
	}
	if strings.Contains(ref, ":") {
		return nil, &NoEntryError{ID: ref}
	}
	var found []*Item
	for i := range l.Items {
		if _, slug := ids.Split(l.Items[i].ID); slug == ref {
			found = append(found, &l.Items[i])
		}
	}
	switch len(found) {
	case 0:
		return nil, &NoEntryError{ID: ref}
	case 1:
		return found[0], nil
	}
	names := make([]string, len(found))
	for i, it := range found {
		names[i] = it.ID
	}
	sort.Strings(names)
	return nil, fmt.Errorf("%s could mean %s; name the kind", ref, strings.Join(names, " or "))
}

var hexHash = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// CheckItem reports why an item breaks the contract.
func CheckItem(it Item) error {
	if err := ids.Check(it.ID); err != nil {
		return err
	}
	if err := oneLine("path", it.Path); err != nil {
		return fmt.Errorf("%s: %w", it.ID, err)
	}
	switch {
	case it.Hash != "" && it.Unbindable != "":
		return fmt.Errorf("%s has both a hash and a reason it cannot be bound", it.ID)
	case it.Hash != "":
		if !hexHash.MatchString(it.Hash) {
			return fmt.Errorf("%s: hash %q is not sha256:<64 lowercase hex>", it.ID, it.Hash)
		}
	default:
		if err := oneLine("unbindable", it.Unbindable); err != nil {
			return fmt.Errorf("%s: %w", it.ID, err)
		}
	}
	return nil
}

// CheckListing reports every way a listing breaks the contract: an item that
// fails CheckItem, a problem without words, or one id listed twice.
func CheckListing(l *Listing) []error {
	var errs []error
	seen := map[string]bool{}
	for _, it := range l.Items {
		if err := CheckItem(it); err != nil {
			errs = append(errs, err)
			continue
		}
		if seen[it.ID] {
			errs = append(errs, fmt.Errorf("%s is listed twice", it.ID))
		}
		seen[it.ID] = true
	}
	for _, p := range l.Problems {
		if err := oneLine("problem", p.Problem); err != nil {
			errs = append(errs, err)
		} else if err := oneLine("detail", p.Detail); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.Problem, err))
		}
	}
	return errs
}

func oneLine(name, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is empty", name)
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", name)
		}
	}
	return nil
}

// Pinned is the binder a ledger's pin names, opened and held to the
// contract: every answer it gives is checked before writ uses it.
type Pinned struct {
	ID ids.Binder
	// Where says where it was found, for messages: "built in" or the
	// executable's path.
	Where string
	impl  Binder
}

// Builtins are binders compiled into writ, by name. They are never looked up
// on PATH, so an executable cannot stand in for one.
type Builtins map[string]Binder

// ExecPrefix is the prefix of an external binder's executable name.
const ExecPrefix = "writ-binder-"

// Open finds the binder a pin names: a built-in by name, or the executable
// writ-binder-<name> on PATH. It asks the binder to describe itself and
// refuses one that does not answer to the pin's name and version.
func Open(pin ids.Binder, builtins Builtins) (*Pinned, error) {
	var impl Binder
	where := "built in"
	if b, ok := builtins[pin.Name]; ok {
		impl = b
	} else {
		path, err := exec.LookPath(ExecPrefix + pin.Name)
		if err != nil {
			return nil, &MissingError{Pin: pin}
		}
		impl, where = &Exec{Path: path}, path
	}
	got, err := impl.Describe()
	if err != nil {
		return nil, fmt.Errorf("binder %s (%s): %w", pin, where, err)
	}
	if got != pin {
		return nil, &MismatchError{Pin: pin, Got: got, Where: where}
	}
	return &Pinned{ID: pin, Where: where, impl: impl}, nil
}

// MissingError is a pinned binder writ cannot find.
type MissingError struct{ Pin ids.Binder }

func (e *MissingError) Error() string {
	return fmt.Sprintf("the ledger pins binder %s, and no %s%s is on PATH", e.Pin, ExecPrefix, e.Pin.Name)
}

// MismatchError is a binder that describes itself as something other than
// the pin.
type MismatchError struct {
	Pin, Got ids.Binder
	Where    string
}

func (e *MismatchError) Error() string {
	return fmt.Sprintf("the ledger pins binder %s, and %s (%s) describes itself as %s", e.Pin, e.Pin.Name, e.Where, e.Got)
}

// ContractError is an answer that breaks the binder contract. writ refuses it
// rather than guess.
type ContractError struct {
	Binder ids.Binder
	Errs   []error
}

func (e *ContractError) Error() string {
	msg := fmt.Sprintf("binder %s broke its contract: %v", e.Binder, e.Errs[0])
	if len(e.Errs) > 1 {
		msg += fmt.Sprintf(" (and %d more)", len(e.Errs)-1)
	}
	return msg
}

// List lists every entry at a commit, refusing a listing that breaks the
// contract.
func (p *Pinned) List(gitDir, commit string) (*Listing, error) {
	l, err := p.impl.List(gitDir, commit)
	if err != nil {
		return nil, err
	}
	if errs := CheckListing(l); len(errs) > 0 {
		return nil, &ContractError{Binder: p.ID, Errs: errs}
	}
	return l, nil
}

// Bind answers for one id. The id must pass writ's syntax before the binder
// is asked, and the answer must be for that id.
func (p *Pinned) Bind(gitDir, commit, id string) (*Item, error) {
	if err := ids.Check(id); err != nil {
		return nil, err
	}
	it, err := p.impl.Bind(gitDir, commit, id)
	if err != nil {
		return nil, err
	}
	if err := CheckItem(*it); err != nil {
		return nil, &ContractError{Binder: p.ID, Errs: []error{err}}
	}
	if it.ID != id {
		return nil, &ContractError{Binder: p.ID, Errs: []error{fmt.Errorf("asked for %s, it answered for %s", id, it.ID)}}
	}
	return it, nil
}

// Resolve answers for what a person typed: an id is bound directly, and a
// bare slug is looked up in the listing first.
func (p *Pinned) Resolve(gitDir, commit, ref string) (*Item, error) {
	ref = strings.TrimSpace(ref)
	if strings.Contains(ref, ":") {
		return p.Bind(gitDir, commit, ref)
	}
	l, err := p.List(gitDir, commit)
	if err != nil {
		return nil, err
	}
	return Lookup(l, ref)
}
