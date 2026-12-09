package act

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// LedgerVersion is the ledger record format version.
const LedgerVersion = 1

// LedgerPath is where a ledger's record lives on its branch. Every other
// record is named by its own hash; this path is fixed, so a branch holds one
// ledger record. Another, whether a second writer's or one copied from
// another ledger, can only replace it, and writers and verify refuse a commit
// that changes a record.
const LedgerPath = "ledger.json"

// Ledger is a ledger's record. It gives the ledger its id, which every act,
// pin and set-aside recorded on the ledger names, so a record copied from
// another ledger, even one signed by a key this ledger's signer list holds,
// names another id and counts for nothing here. On a ledger writ 0.2.0 made,
// whose records name no ledger, it also seals the records already there: they
// count because the ledger record lists them, and no record of theirs added
// later does.
//
// It is signed under the acts' namespace, as a pin is, by the person's writer
// that made the ledger or sealed it.
type Ledger struct {
	V int
	// ID is the ledger's id: 32 random bytes, in lowercase hex, drawn when the
	// record is made.
	ID string
	// At is when the record was made, in TimeFormat.
	At string
	// RecordedBy is the principal that made and signed it.
	RecordedBy string
	// Sealed are the paths of the records on the ledger when it was sealed
	// that name no ledger, sorted. A ledger made with its record seals
	// nothing.
	Sealed []string
}

// LedgerRecord is a ledger record and its signature: the content of
// LedgerPath.
type LedgerRecord struct {
	Ledger Ledger
	Sig    Sig
}

// NewLedgerID draws a new ledger id.
func NewLedgerID() string {
	var b [32]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails
	return hex.EncodeToString(b[:])
}

func (l Ledger) fields() []field {
	return []field{
		{key: "at", str: l.At},
		{key: "id", str: l.ID},
		{key: "recorded_by", str: l.RecordedBy},
		{key: "sealed", list: l.Sealed, isL: true},
		{key: "v", num: l.V, isN: true},
	}
}

// Canonical is the bytes that are signed.
func (l Ledger) Canonical() []byte {
	var b strings.Builder
	b.WriteByte('{')
	for i, f := range l.fields() {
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

// Seals reports whether the record seals the record at path.
func (l Ledger) Seals(path string) bool {
	_, found := slices.BinarySearch(l.Sealed, path)
	return found
}

// Time is At parsed. It is only meaningful on a valid record.
func (l Ledger) Time() time.Time {
	t, _ := time.Parse(TimeFormat, l.At)
	return t
}

// sealable is the path of a record that can name no ledger: an act, a pin or
// a set-aside.
var sealable = regexp.MustCompile(`^(acts/[0-9]{4}/[0-9a-f]{64}|pins/[0-9a-f]{64}|asides/[0-9]{4}/[0-9a-f]{64})\.json$`)

// Validate reports the first way a ledger record is not well formed.
func (l Ledger) Validate() error {
	if l.V != LedgerVersion {
		return fmt.Errorf("v is %d, and this writ reads ledger record version %d", l.V, LedgerVersion)
	}
	if !hexID.MatchString(l.ID) {
		return fmt.Errorf("id %q is not a ledger id, 64 lowercase hex", l.ID)
	}
	if t, err := time.Parse(TimeFormat, l.At); err != nil || t.Format(TimeFormat) != l.At {
		return fmt.Errorf("at %q is not an RFC 3339 UTC time in whole seconds", l.At)
	}
	if err := ValidPrincipal("recorded_by", l.RecordedBy); err != nil {
		return err
	}
	for i, p := range l.Sealed {
		if !sealable.MatchString(p) {
			return fmt.Errorf("sealed %q is not the path of an act, a pin or a set-aside", p)
		}
		if i > 0 && l.Sealed[i-1] >= p {
			return errors.New("sealed is not sorted, one path to a line")
		}
	}
	return nil
}

// File renders the record as its file, in the one form ParseLedger accepts.
func (r LedgerRecord) File() []byte { return render("ledger", r.Ledger.fields(), r.Sig) }

// ParseLedger reads the ledger record, refusing anything that is not exactly
// the file a writer of this version would have written for it at LedgerPath.
func ParseLedger(path string, data []byte) (LedgerRecord, error) {
	var top map[string]json.RawMessage
	if err := strictDecode(data, &top); err != nil {
		return LedgerRecord{}, fmt.Errorf("not a JSON object: %w", err)
	}
	if err := exactKeys("the file", top, []string{"ledger", "sig"}); err != nil {
		return LedgerRecord{}, err
	}
	sig, err := parseSig(top["sig"])
	if err != nil {
		return LedgerRecord{}, err
	}
	var raw map[string]json.RawMessage
	if err := strictDecode(top["ledger"], &raw); err != nil {
		return LedgerRecord{}, fmt.Errorf("ledger is not a JSON object: %w", err)
	}
	if err := exactKeys("the ledger record", raw, []string{"at", "id", "recorded_by", "sealed", "v"}); err != nil {
		return LedgerRecord{}, err
	}
	var l Ledger
	for k, ptr := range map[string]*string{"at": &l.At, "id": &l.ID, "recorded_by": &l.RecordedBy} {
		if err := json.Unmarshal(raw[k], ptr); err != nil {
			return LedgerRecord{}, fmt.Errorf("%s is not a string", k)
		}
	}
	if err := json.Unmarshal(raw["sealed"], &l.Sealed); err != nil {
		return LedgerRecord{}, errors.New("sealed is not a list of paths")
	}
	n, err := strconv.Atoi(string(raw["v"]))
	if err != nil {
		return LedgerRecord{}, errors.New("v is not an integer")
	}
	l.V = n
	if err := l.Validate(); err != nil {
		return LedgerRecord{}, err
	}
	r := LedgerRecord{Ledger: l, Sig: sig}
	if !bytes.Equal(r.File(), data) {
		return LedgerRecord{}, errors.New("the file is not in writ's canonical form, so its bytes are not a function of its ledger record")
	}
	if path != LedgerPath {
		return LedgerRecord{}, fmt.Errorf("the ledger record's own path is %s", LedgerPath)
	}
	return r, nil
}
