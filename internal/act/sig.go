package act

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pbleisch/writ/internal/sig"
)

// Sig is a record's signature envelope: the algorithm, the signing key's
// fingerprint and the signature. The envelope names the key rather than
// carrying it, so a reader verifies a record only against a signer list,
// which holds the keys.
//
// The signature is made over the record's canonical bytes, under the record's
// namespace as the FIPS 204 or FIPS 205 context string (see package sig).
type Sig struct {
	// Alg is the signing key's algorithm.
	Alg sig.Algorithm
	// Key is the signing key's fingerprint, sha256:<64 hex> over its
	// SubjectPublicKeyInfo DER.
	Key string
	// Value is the signature.
	Value []byte
}

// NewSig is the envelope for a signature by pub.
func NewSig(pub sig.PublicKey, value []byte) Sig {
	return Sig{Alg: pub.Algorithm(), Key: pub.Fingerprint(), Value: value}
}

// sigFields are the envelope's keys, in the order a file holds them.
var sigFields = []string{"alg", "key", "value"}

// validate reports the first way an envelope is not one writ writes: an
// algorithm writ does not know, a key that is not a fingerprint, or a
// signature that is not the algorithm's size.
func (s Sig) validate() error {
	if _, err := sig.ParseAlgorithm(string(s.Alg)); err != nil {
		return fmt.Errorf("sig: %w", err)
	}
	if !hexHash.MatchString(s.Key) {
		return fmt.Errorf("sig: key %q is not a key fingerprint, sha256:<64 hex>", s.Key)
	}
	if want := s.Alg.SignatureSize(); len(s.Value) != want {
		return fmt.Errorf("sig: value is %d bytes, and a %s signature is %d", len(s.Value), s.Alg, want)
	}
	return nil
}

// write writes the envelope as a file holds it, indented under a record.
func (s Sig) write(b *strings.Builder) {
	b.WriteString("{\n")
	vals := []string{string(s.Alg), s.Key, base64.StdEncoding.EncodeToString(s.Value)}
	for i, k := range sigFields {
		b.WriteString("    ")
		writeString(b, k)
		b.WriteString(": ")
		writeString(b, vals[i])
		if i < len(sigFields)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("  }")
}

// parseSig reads a file's signature envelope. It refuses an envelope with a
// key missing or one this writ does not know, and base64 that is not the
// one standard, padded encoding of its bytes; that the envelope's rendering
// is the file's is checked with the rest of the record.
func parseSig(raw json.RawMessage) (Sig, error) {
	var m map[string]json.RawMessage
	if err := strictDecode(raw, &m); err != nil {
		var old string
		if json.Unmarshal(raw, &old) == nil {
			return Sig{}, fmt.Errorf("sig is a string, as writ 0.1 signed records with SSH signatures; this writ reads only its own signature envelope")
		}
		return Sig{}, fmt.Errorf("sig is not a JSON object")
	}
	if err := exactKeys("sig", m, sigFields); err != nil {
		return Sig{}, err
	}
	var alg, key, value string
	for k, p := range map[string]*string{"alg": &alg, "key": &key, "value": &value} {
		if err := json.Unmarshal(m[k], p); err != nil {
			return Sig{}, fmt.Errorf("sig: %s is not a string", k)
		}
	}
	v, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || base64.StdEncoding.EncodeToString(v) != value {
		return Sig{}, fmt.Errorf("sig: value is not standard, padded base64")
	}
	s := Sig{Alg: sig.Algorithm(alg), Key: key, Value: v}
	if err := s.validate(); err != nil {
		return Sig{}, err
	}
	return s, nil
}
