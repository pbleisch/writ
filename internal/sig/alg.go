// Package sig is writ's signature cryptography: the algorithms writ trusts and
// their status, public keys and their fingerprints, key files, verification,
// and the seam a signer plugs into. It is the only cryptographic glue writ
// owns, so every other package signs and verifies through it.
//
// A signature is made over a message under a namespace, writ-act@v1 or
// writ-recover@v1. The namespace is the FIPS 204 or FIPS 205 context string,
// so a signature made under one namespace never verifies under the other.
package sig

import (
	"encoding/asn1"
	"fmt"
	"slices"
	"sync"
	"testing"
)

// Algorithm is writ's name for a signature algorithm, the name records and
// signer lists spell.
type Algorithm string

// The algorithms writ knows. Writers' keys are ML-DSA-65 (FIPS 204); recovery
// keys are SLH-DSA-SHA2-128s (FIPS 205).
const (
	MLDSA65        Algorithm = "ml-dsa-65"
	SLHDSASHA2128s Algorithm = "slh-dsa-sha2-128s"
)

// Status says what writ still trusts an algorithm for.
type Status int

const (
	// Current: keys of the algorithm sign and verify.
	Current Status = iota + 1
	// RetiredOnly: the algorithm is no longer trusted for new signatures.
	// Its signatures count only for a retired key's record set, and writ
	// refuses to sign with it.
	RetiredOnly
)

func (s Status) String() string {
	switch s {
	case Current:
		return "current"
	case RetiredOnly:
		return "retired-only"
	}
	return fmt.Sprintf("Status(%d)", int(s))
}

// algorithm is one row of the table.
type algorithm struct {
	name          Algorithm
	oid           asn1.ObjectIdentifier
	status        Status
	publicKeySize int // the FIPS raw public key, in bytes
	signatureSize int // in bytes
}

// table is every algorithm writ knows, in the order [Algorithms] lists them.
// Changing an algorithm's status is a writ release: it is how writ stops
// trusting an algorithm for new signatures.
var table = []algorithm{
	{
		name:          MLDSA65,
		oid:           asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, // id-ml-dsa-65
		status:        Current,
		publicKeySize: 1952,
		signatureSize: 3309,
	},
	{
		name:          SLHDSASHA2128s,
		oid:           asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, // id-slh-dsa-sha2-128s
		status:        Current,
		publicKeySize: 32,
		signatureSize: 7856,
	},
}

// overrides holds statuses set by [OverrideStatusForTest].
var overrides = struct {
	sync.RWMutex
	m map[Algorithm]Status
}{m: map[Algorithm]Status{}}

func lookup(a Algorithm) (algorithm, bool) {
	for _, row := range table {
		if row.name == a {
			return row, true
		}
	}
	return algorithm{}, false
}

func byOID(oid asn1.ObjectIdentifier) (algorithm, bool) {
	for _, row := range table {
		if row.oid.Equal(oid) {
			return row, true
		}
	}
	return algorithm{}, false
}

// ParseAlgorithm reads writ's name for an algorithm. An algorithm writ does not
// know is refused.
func ParseAlgorithm(name string) (Algorithm, error) {
	if _, ok := lookup(Algorithm(name)); !ok {
		return "", fmt.Errorf("unknown signature algorithm %q", name)
	}
	return Algorithm(name), nil
}

// Algorithms lists every algorithm writ knows.
func Algorithms() []Algorithm {
	names := make([]Algorithm, len(table))
	for i, row := range table {
		names[i] = row.name
	}
	return names
}

// Status is the algorithm's status, or 0 for an algorithm writ does not know.
func (a Algorithm) Status() Status {
	row, ok := lookup(a)
	if !ok {
		return 0
	}
	overrides.RLock()
	defer overrides.RUnlock()
	if s, ok := overrides.m[a]; ok {
		return s
	}
	return row.status
}

// OID is the algorithm's object identifier, as SubjectPublicKeyInfo and PKCS#8
// name it, or nil for an algorithm writ does not know.
func (a Algorithm) OID() asn1.ObjectIdentifier {
	row, _ := lookup(a)
	return slices.Clone(row.oid)
}

// PublicKeySize is the size of the algorithm's raw public key, in bytes.
func (a Algorithm) PublicKeySize() int {
	row, _ := lookup(a)
	return row.publicKeySize
}

// SignatureSize is the size of the algorithm's signatures, in bytes.
func (a Algorithm) SignatureSize() int {
	row, _ := lookup(a)
	return row.signatureSize
}

// OverrideStatusForTest gives an algorithm a status until t ends. It is how a
// test rehearses an algorithm becoming retired-only without a writ release.
// Tests that use it must not run in parallel with tests that sign.
func OverrideStatusForTest(t testing.TB, a Algorithm, s Status) {
	t.Helper()
	if _, ok := lookup(a); !ok {
		t.Fatalf("OverrideStatusForTest: unknown algorithm %q", a)
	}
	if s != Current && s != RetiredOnly {
		t.Fatalf("OverrideStatusForTest: invalid status %v", s)
	}
	overrides.Lock()
	old, had := overrides.m[a]
	overrides.m[a] = s
	overrides.Unlock()
	t.Cleanup(func() {
		overrides.Lock()
		defer overrides.Unlock()
		if had {
			overrides.m[a] = old
		} else {
			delete(overrides.m, a)
		}
	})
}
