package sig

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// PublicKey is a public key of an algorithm writ knows. Its encoding is the
// DER of an X.509 SubjectPublicKeyInfo (SPKI), and its fingerprint is
// SHA-256 over that DER. The zero PublicKey is no key.
type PublicKey struct {
	alg Algorithm
	der []byte

	mldsa  *mldsa.PublicKey
	slhdsa *slhdsa.PublicKey
}

// subjectPublicKeyInfo is RFC 5280's SubjectPublicKeyInfo.
type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// marshalSPKI encodes a raw public key as SPKI DER. Both algorithms' SPKI have
// no parameters field (RFC 9881, RFC 9909) and hold the raw FIPS public key as
// the bit string.
func marshalSPKI(alg algorithm, raw []byte) []byte {
	der, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: alg.oid},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: 8 * len(raw)},
	})
	if err != nil {
		panic("sig: marshal SubjectPublicKeyInfo: " + err.Error())
	}
	return der
}

// ParseSPKI reads a public key from SPKI DER. It refuses an algorithm writ
// does not know, a key of the wrong size, a parameters field, trailing data,
// and any encoding but the one DER encoding of the key, so one key has one
// fingerprint.
func ParseSPKI(der []byte) (PublicKey, error) {
	var info subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil {
		return PublicKey{}, fmt.Errorf("public key: not a SubjectPublicKeyInfo: %w", err)
	}
	if len(rest) > 0 {
		return PublicKey{}, errors.New("public key: trailing data after the SubjectPublicKeyInfo")
	}
	alg, ok := byOID(info.Algorithm.Algorithm)
	if !ok {
		return PublicKey{}, fmt.Errorf("public key: unknown algorithm %s", info.Algorithm.Algorithm)
	}
	if len(info.Algorithm.Parameters.FullBytes) > 0 {
		return PublicKey{}, fmt.Errorf("public key: %s keys have no parameters field", alg.name)
	}
	raw := info.PublicKey.Bytes
	if info.PublicKey.BitLength != 8*alg.publicKeySize || len(raw) != alg.publicKeySize {
		return PublicKey{}, fmt.Errorf("public key: %s keys are %d bytes; this one is %d bits",
			alg.name, alg.publicKeySize, info.PublicKey.BitLength)
	}
	if !bytes.Equal(der, marshalSPKI(alg, raw)) {
		return PublicKey{}, errors.New("public key: SubjectPublicKeyInfo is not in its DER encoding")
	}
	k := PublicKey{alg: alg.name, der: bytes.Clone(der)}
	switch alg.name {
	case MLDSA65:
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return PublicKey{}, fmt.Errorf("public key: %w", err)
		}
		mk, ok := pub.(*mldsa.PublicKey)
		if !ok || mk.Parameters() != mldsa.MLDSA65() {
			return PublicKey{}, fmt.Errorf("public key: %s SPKI holds a %T", alg.name, pub)
		}
		k.mldsa = mk
	case SLHDSASHA2128s:
		sk := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
		if err := sk.UnmarshalBinary(raw); err != nil {
			return PublicKey{}, fmt.Errorf("public key: %s: %w", alg.name, err)
		}
		k.slhdsa = &sk
	default:
		panic("sig: no implementation for " + string(alg.name))
	}
	return k, nil
}

// NewPublicKey makes a PublicKey from a library key: a *mldsa.PublicKey of
// ML-DSA-65, or an SLH-DSA-SHA2-128s slhdsa.PublicKey or *slhdsa.PublicKey.
func NewPublicKey(pub crypto.PublicKey) (PublicKey, error) {
	var name Algorithm
	var raw []byte
	switch k := pub.(type) {
	case *mldsa.PublicKey:
		if k.Parameters() != mldsa.MLDSA65() {
			return PublicKey{}, fmt.Errorf("public key: %s is not an algorithm writ knows", k.Parameters())
		}
		name, raw = MLDSA65, k.Bytes()
	case slhdsa.PublicKey:
		return NewPublicKey(&k)
	case *slhdsa.PublicKey:
		if k.ID != slhdsa.SHA2_128s {
			return PublicKey{}, fmt.Errorf("public key: %s is not an algorithm writ knows", k.ID)
		}
		b, err := k.MarshalBinary()
		if err != nil {
			return PublicKey{}, fmt.Errorf("public key: %w", err)
		}
		name, raw = SLHDSASHA2128s, b
	default:
		return PublicKey{}, fmt.Errorf("public key: %T is not a key writ knows", pub)
	}
	row, _ := lookup(name)
	return ParseSPKI(marshalSPKI(row, raw))
}

// Algorithm is the key's algorithm, or "" for the zero PublicKey.
func (k PublicKey) Algorithm() Algorithm { return k.alg }

// SPKI is the key's SubjectPublicKeyInfo DER.
func (k PublicKey) SPKI() []byte { return bytes.Clone(k.der) }

// Fingerprint names the key: "sha256:" and the lowercase hex of SHA-256 over
// its SPKI DER.
func (k PublicKey) Fingerprint() string {
	sum := sha256.Sum256(k.der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Equal reports whether k and x are the same key.
func (k PublicKey) Equal(x PublicKey) bool {
	return k.alg == x.alg && bytes.Equal(k.der, x.der)
}

func (k PublicKey) isZero() bool { return k.alg == "" }
