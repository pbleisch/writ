package ledger

import (
	"sort"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/binder"
	"github.com/pbleisch/writ/internal/ids"
)

// State is what the ledger and the entry say together. The fold is kept's
// register (kept decision 0032): a grant adds its hash to the entry's set, a
// retire empties the set, an entry has standing when the set holds the hash its
// content produces now, and a granted entry whose file is gone keeps standing
// and says so (kept decision 0021).
type State string

const (
	// Granted: a grant in force names the hash the entry produces now.
	Granted State = "granted"
	// Revised: it was granted, and its binding content has changed since, or
	// the binder that hashes it now is not the one its grant was hashed by.
	Revised State = "revised"
	// Never: no act names it.
	Never State = "never"
	// Retired: a retire ended its standing.
	Retired State = "retired"
	// Absent: granted, and the binder does not hold the entry at this commit.
	// It keeps its standing, because an absence cannot be told from a bad
	// checkout.
	Absent State = "absent"
	// Unbinding: a grant names it, and the binder says it cannot be bound now
	// (for corpus@1, its schema says hash: [] or is gone), so no content can
	// match a grant.
	Unbinding State = "unbinding"
)

// Standing is one entry's place in the register.
type Standing struct {
	Entry string
	// Kind is the kind part of the entry's id, for grouping.
	Kind  string
	State State
	// Hash is what the binder says the entry's binding content hashes to now,
	// and Binder is that binder. Hash is empty when the entry is absent or
	// cannot be bound.
	Hash   string
	Binder string
	// Unhashable is why Hash is empty for an entry that is present.
	Unhashable string
	// Act is the act behind the state: the grant in force for Granted (the
	// latest, when several signers granted the same content), the latest
	// grant for Revised, Absent and Unbinding, the retire for Retired.
	Act *act.Record
	// Grants are, for Granted, every grant in force that matches the entry
	// now, oldest first: one per signer that vouched for this content, or
	// more.
	Grants []act.Record
	// Acts is every act on the entry, oldest first.
	Acts []act.Record
	// verb is the verb of the grant the state speaks of: the one in force, or
	// else the latest. It decides the reader's words.
	verb string
}

type history struct {
	acts    []act.Record
	granted map[string][]act.Record // binder + " " + hash -> grants in force, oldest first
	latest  *act.Record
	retired *act.Record
}

// grantKey is what a grant answers to: a hash, and the binder that computed
// it. A hash from another binder, even an upgrade of the same one, answered a
// different question.
func grantKey(binder, hash string) string { return binder + " " + hash }

func fold(recs []act.Record) map[string]*history {
	out := map[string]*history{}
	for i := range recs {
		rec := recs[i]
		h, ok := out[rec.Act.Entry]
		if !ok {
			h = &history{granted: map[string][]act.Record{}}
			out[rec.Act.Entry] = h
		}
		h.acts = append(h.acts, rec)
		switch rec.Act.Kind {
		case act.Grant:
			k := grantKey(rec.Act.BinderOf(), rec.Act.Hash)
			h.granted[k] = append(h.granted[k], rec)
			h.latest = &rec
		case act.Retire:
			h.granted = map[string][]act.Record{}
			h.retired = &rec
		}
	}
	return out
}

// Derive computes standing for every entry the binder can bind, every entry
// it cannot that an act names, and every entry an act names that the binder
// does not hold. recs must already be in order (see Order). b is the binder
// that produced the listing.
func Derive(l *binder.Listing, recs []act.Record, b ids.Binder) []Standing {
	folded := fold(recs)
	var out []Standing
	present := map[string]bool{}
	for i := range l.Items {
		it := &l.Items[i]
		present[it.ID] = true
		h := folded[it.ID]
		if h == nil && !it.Bound() {
			continue
		}
		out = append(out, standing(it, b, h))
	}
	for id, h := range folded {
		if !present[id] {
			out = append(out, absent(id, h))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entry < out[j].Entry })
	return out
}

// Of computes one entry's standing. it is nil when the binder does not hold
// the entry.
func Of(id string, it *binder.Item, recs []act.Record, b ids.Binder) Standing {
	h := fold(recs)[id]
	if it == nil {
		if h == nil {
			return Standing{Entry: id, Kind: ids.Kind(id), State: Never}
		}
		return absent(id, h)
	}
	return standing(it, b, h)
}

func standing(it *binder.Item, b ids.Binder, h *history) Standing {
	s := Standing{Entry: it.ID, Kind: ids.Kind(it.ID), Hash: it.Hash, Binder: b.String(), Unhashable: it.Unbindable}
	switch {
	case h == nil:
		s.State = Never
		return s
	case len(h.granted) == 0:
		s.Acts = h.acts
		s.verb = verbOf(h.latest)
		if h.retired == nil {
			s.State = Never
			return s
		}
		s.State, s.Act = Retired, h.retired
		return s
	}
	s.Acts = h.acts
	if gs, ok := h.granted[grantKey(s.Binder, s.Hash)]; ok && it.Bound() {
		g := gs[len(gs)-1]
		s.State, s.Act, s.Grants, s.verb = Granted, &g, gs, g.Act.Verb
		return s
	}
	s.Act, s.verb = h.latest, verbOf(h.latest)
	if !it.Bound() {
		s.State = Unbinding
		return s
	}
	s.State = Revised
	return s
}

func absent(id string, h *history) Standing {
	s := Standing{Entry: id, Kind: ids.Kind(id), Acts: h.acts, verb: verbOf(h.latest)}
	if len(h.granted) == 0 {
		s.State, s.Act = Retired, h.retired
		if h.retired == nil {
			s.State = Never
		}
		return s
	}
	s.State, s.Act = Absent, h.latest
	return s
}

// By keeps one signer's grants and every retire, in order: the acts that
// decide whether that signer's grant on an entry is in force. A release by any
// counted signer ends every grant on the entry, that signer's included.
func By(recs []act.Record, principal string) []act.Record {
	var out []act.Record
	for _, r := range recs {
		if r.Act.Kind == act.Retire || r.Act.RecordedBy == principal {
			out = append(out, r)
		}
	}
	return out
}

func verbOf(r *act.Record) string {
	if r == nil {
		return ""
	}
	return r.Act.Verb
}

// InForce reports whether any grant on the entry is still in force, whatever
// the content says now.
func (s Standing) InForce() bool {
	return s.State == Granted || s.State == Revised || s.State == Absent || s.State == Unbinding
}

// Word is how a reader names the entry's state, in the words of the verb its
// grant was made with: an approved entry reads approved and edited since
// approval, a ratified one ratified and edited since ratification. A grant
// from before acts recorded their verb reads granted.
func (s Standing) Word() string {
	switch s.State {
	case Granted:
		return Participle(s.verb)
	case Revised:
		return "edited since " + noun(s.verb)
	case Never:
		return "not granted"
	case Retired:
		return "released"
	case Absent:
		return Participle(s.verb) + ", entry absent"
	case Unbinding:
		return Participle(s.verb) + ", cannot be bound now"
	}
	return string(s.State)
}

// GrantWord is what the entry would be called with a grant in force:
// approved, ratified or granted.
func (s Standing) GrantWord() string { return Participle(s.verb) }

// Participle is the past participle of a granting verb: approved, ratified, or
// granted for a grant that recorded no verb.
func Participle(verb string) string {
	switch verb {
	case act.Approve:
		return "approved"
	case act.Ratify:
		return "ratified"
	}
	return "granted"
}

func noun(verb string) string {
	switch verb {
	case act.Approve:
		return "approval"
	case act.Ratify:
		return "ratification"
	}
	return "grant"
}
