package act

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pbleisch/writ/internal/ids"
)

// PinVersion is the pin record format version this writ writes. Version 3
// names the ledger it was recorded on, as an act does; version 2, which writ
// 0.2.0 wrote, names none and counts only where the ledger's record seals it.
// Both are signed in writ's own envelope (see [Sig]); version 1, signed with
// an SSH signature, is not read.
const PinVersion = 3

// PinUnboundVersion is the pin version from before records named their
// ledger.
const PinUnboundVersion = 2

// Pin names the binder a ledger's readers must use: which executable answers
// "what is this entry's binding hash at this commit". It lives on the ledger
// branch beside the acts, signed by the writer like an act, so a task agent
// cannot swap the binder for one that says yes to everything. A ledger with
// no pin reads as pinned to corpus@1. The latest pin (by at, then id) is in
// force; a new pin is added, never edited.
//
// A pin is signed under the acts' namespace (Namespace), so a signer list that
// admits a writer's acts admits its pins. Neither can stand in for the other:
// a signature covers one record's canonical bytes, and a pin's keys are not an
// act's.
type Pin struct {
	V int
	// Ledger is the id of the ledger the pin was recorded on; a pin of
	// PinUnboundVersion has none.
	Ledger string
	// Binder is "name@version".
	Binder string
	// At is when it was pinned, in TimeFormat.
	At string
	// RecordedBy is the principal that wrote and signed it.
	RecordedBy string
}

// PinRecord is a pin and its signature: the content of one file.
type PinRecord struct {
	Pin Pin
	Sig Sig
}

// Bound reports a pin that names its ledger.
func (p Pin) Bound() bool { return p.V >= PinVersion }

func (p Pin) fields() []field {
	out := []field{
		{key: "at", str: p.At},
		{key: "binder", str: p.Binder},
	}
	if p.Bound() {
		out = append(out, field{key: "ledger", str: p.Ledger})
	}
	return append(out,
		field{key: "recorded_by", str: p.RecordedBy},
		field{key: "v", num: p.V, isN: true},
	)
}

// Canonical is the bytes that are signed and hashed into the id.
func (p Pin) Canonical() []byte {
	var b strings.Builder
	b.WriteByte('{')
	for i, f := range p.fields() {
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
func (p Pin) ID() string {
	sum := sha256.Sum256(p.Canonical())
	return hex.EncodeToString(sum[:])
}

// Path is where the pin's file lives on the ledger branch.
func (p Pin) Path() string { return "pins/" + p.ID() + ".json" }

// Time is At parsed. It is only meaningful on a valid pin.
func (p Pin) Time() time.Time {
	t, _ := time.Parse(TimeFormat, p.At)
	return t
}

// Validate reports the first way a pin is not well formed.
func (p Pin) Validate() error {
	if err := validBinding("pin", p.V, PinVersion, PinUnboundVersion, p.Ledger); err != nil {
		return err
	}
	if _, err := ids.ParseBinder(p.Binder); err != nil {
		return err
	}
	if t, err := time.Parse(TimeFormat, p.At); err != nil || t.Format(TimeFormat) != p.At {
		return fmt.Errorf("at %q is not an RFC 3339 UTC time in whole seconds", p.At)
	}
	return ValidPrincipal("recorded_by", p.RecordedBy)
}

// ID is the pin's id.
func (r PinRecord) ID() string { return r.Pin.ID() }

// File renders the record as its file, in the one form ParsePin accepts.
func (r PinRecord) File() []byte { return render("pin", r.Pin.fields(), r.Sig) }

// ParsePin reads one pin file, refusing anything that is not exactly the file
// a writer of this version would have written for this pin at this path.
func ParsePin(path string, data []byte) (PinRecord, error) {
	var top map[string]json.RawMessage
	if err := strictDecode(data, &top); err != nil {
		return PinRecord{}, fmt.Errorf("not a JSON object: %w", err)
	}
	if err := exactKeys("the file", top, []string{"pin", "sig"}); err != nil {
		return PinRecord{}, err
	}
	sig, err := parseSig(top["sig"])
	if err != nil {
		return PinRecord{}, err
	}
	var raw map[string]json.RawMessage
	if err := strictDecode(top["pin"], &raw); err != nil {
		return PinRecord{}, fmt.Errorf("pin is not a JSON object: %w", err)
	}
	var p Pin
	if vRaw, ok := raw["v"]; ok {
		n, err := strconv.Atoi(string(vRaw))
		if err != nil {
			return PinRecord{}, fmt.Errorf("v is not an integer")
		}
		p.V = n
	}
	strs := map[string]*string{"at": &p.At, "binder": &p.Binder, "recorded_by": &p.RecordedBy}
	want := []string{"at", "binder", "recorded_by", "v"}
	if p.Bound() {
		strs["ledger"] = &p.Ledger
		want = append(want, "ledger")
	}
	if err := exactKeys("the pin", raw, want); err != nil {
		return PinRecord{}, err
	}
	for k, ptr := range strs {
		if err := json.Unmarshal(raw[k], ptr); err != nil {
			return PinRecord{}, fmt.Errorf("%s is not a string", k)
		}
	}
	if err := p.Validate(); err != nil {
		return PinRecord{}, err
	}
	r := PinRecord{Pin: p, Sig: sig}
	if !bytes.Equal(r.File(), data) {
		return PinRecord{}, fmt.Errorf("the file is not in writ's canonical form, so its bytes are not a function of its pin")
	}
	if path != p.Path() {
		return PinRecord{}, fmt.Errorf("the pin's own path is %s", p.Path())
	}
	return r, nil
}
