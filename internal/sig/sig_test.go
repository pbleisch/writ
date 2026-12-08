package sig

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	act = "writ-act@v1"
	rec = "writ-recover@v1"
)

var message = []byte("writ test message\n")

func newKey(t *testing.T, alg Algorithm) *PrivateKey {
	t.Helper()
	var lib any
	switch alg {
	case MLDSA65:
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		lib = k
	case SLHDSASHA2128s:
		_, k, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
		if err != nil {
			t.Fatal(err)
		}
		lib = k
	default:
		t.Fatalf("no key generator for %s", alg)
	}
	k, err := NewPrivateKey(lib)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The table's sizes and OIDs agree with the libraries and the RFCs.
func TestAlgorithmTable(t *testing.T) {
	if got := Algorithms(); len(got) != 2 || got[0] != MLDSA65 || got[1] != SLHDSASHA2128s {
		t.Fatalf("Algorithms = %v", got)
	}
	slh := slhdsa.SHA2_128s.Scheme()
	for _, c := range []struct {
		alg     Algorithm
		oid     string
		pubSize int
		sigSize int
	}{
		{MLDSA65, "2.16.840.1.101.3.4.3.18", mldsa.MLDSA65PublicKeySize, mldsa.MLDSA65SignatureSize},
		{SLHDSASHA2128s, "2.16.840.1.101.3.4.3.20", int(slh.PublicKeySize()), int(slh.SignatureSize())},
	} {
		a, err := ParseAlgorithm(string(c.alg))
		if err != nil || a != c.alg {
			t.Fatalf("ParseAlgorithm(%q) = %q, %v", c.alg, a, err)
		}
		if a.OID().String() != c.oid {
			t.Errorf("%s OID = %s, want %s", a, a.OID(), c.oid)
		}
		if a.PublicKeySize() != c.pubSize || a.SignatureSize() != c.sigSize {
			t.Errorf("%s sizes = %d, %d; want %d, %d", a, a.PublicKeySize(), a.SignatureSize(), c.pubSize, c.sigSize)
		}
		if a.Status() != Current {
			t.Errorf("%s is %s", a, a.Status())
		}
	}
	for _, name := range []string{"", "ML-DSA-65", "ml-dsa-44", "ssh-ed25519", "slh-dsa-sha2-128f"} {
		if _, err := ParseAlgorithm(name); err == nil {
			t.Errorf("ParseAlgorithm(%q) accepted", name)
		}
	}
	if Algorithm("ml-dsa-44").Status() != 0 {
		t.Error("an unknown algorithm has a status")
	}
}

// A signature made under one namespace fails under the other, both ways, for
// each algorithm.
func TestCrossNamespaceRefusal(t *testing.T) {
	for _, alg := range Algorithms() {
		t.Run(string(alg), func(t *testing.T) {
			k := newKey(t, alg)
			for _, c := range [][2]string{{act, rec}, {rec, act}} {
				signed, other := c[0], c[1]
				s, err := Sign(k, signed, message)
				if err != nil {
					t.Fatal(err)
				}
				if err := Verify(k.Public(), signed, message, s); err != nil {
					t.Errorf("under %s: %v", signed, err)
				}
				if err := Verify(k.Public(), other, message, s); !errors.Is(err, ErrBadSignature) {
					t.Errorf("signed under %s, verified under %s: %v", signed, other, err)
				}
			}
		})
	}
}

func TestVerifyRefuses(t *testing.T) {
	keys := map[Algorithm]*PrivateKey{}
	for _, alg := range Algorithms() {
		keys[alg] = newKey(t, alg)
	}
	other := map[Algorithm]Algorithm{MLDSA65: SLHDSASHA2128s, SLHDSASHA2128s: MLDSA65}
	for _, alg := range Algorithms() {
		t.Run(string(alg), func(t *testing.T) {
			k := keys[alg]
			s, err := Sign(k, act, message)
			if err != nil {
				t.Fatal(err)
			}
			changedMsg := append(bytes.Clone(message), '!')
			for _, i := range []int{0, len(s) / 2, len(s) - 1} {
				changedSig := bytes.Clone(s)
				changedSig[i] ^= 0x01
				if err := Verify(k.Public(), act, message, changedSig); !errors.Is(err, ErrBadSignature) {
					t.Errorf("changed signature byte: %v", err)
				}
			}
			cases := []struct {
				name      string
				pub       PublicKey
				namespace string
				msg, sig  []byte
				bad       bool // the error is ErrBadSignature
			}{
				{"changed message", k.Public(), act, changedMsg, s, true},
				{"empty message", k.Public(), act, nil, s, true},
				{"wrong algorithm's key", keys[other[alg]].Public(), act, message, s, true},
				{"another key", newKey(t, alg).Public(), act, message, s, true},
				{"empty signature", k.Public(), act, message, nil, true},
				{"truncated signature", k.Public(), act, message, s[:len(s)-1], true},
				{"extended signature", k.Public(), act, message, append(bytes.Clone(s), 0), true},
				{"oversized context", k.Public(), act + strings.Repeat("x", 256-len(act)), message, s, false},
				{"empty namespace", k.Public(), "", message, s, false},
				{"no key", PublicKey{}, act, message, s, false},
			}
			for _, c := range cases {
				err := Verify(c.pub, c.namespace, c.msg, c.sig)
				if err == nil {
					t.Errorf("%s: verified", c.name)
				} else if errors.Is(err, ErrBadSignature) != c.bad {
					t.Errorf("%s: %v", c.name, err)
				}
			}
			// The longest namespace FIPS allows is fine.
			long := strings.Repeat("n", 255)
			s, err = Sign(k, long, message)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(k.Public(), long, message, s); err != nil {
				t.Errorf("255-byte namespace: %v", err)
			}
		})
	}
}

// Signing with a retired-only algorithm fails, while its signatures still
// verify, and the table comes back when the test ends.
func TestRetiredOnlyRefusesToSign(t *testing.T) {
	for _, alg := range Algorithms() {
		t.Run(string(alg), func(t *testing.T) {
			k := newKey(t, alg)
			old, err := Sign(k, act, message)
			if err != nil {
				t.Fatal(err)
			}
			t.Run("retired", func(t *testing.T) {
				OverrideStatusForTest(t, alg, RetiredOnly)
				if alg.Status() != RetiredOnly {
					t.Fatalf("status = %s", alg.Status())
				}
				if s, err := Sign(k, act, message); err == nil || s != nil {
					t.Fatalf("signed with a retired-only algorithm: %v", err)
				} else if !strings.Contains(err.Error(), "retired-only") {
					t.Errorf("error does not say why: %v", err)
				}
				if err := Verify(k.Public(), act, message, old); err != nil {
					t.Errorf("an old signature no longer verifies: %v", err)
				}
			})
			if alg.Status() != Current {
				t.Fatalf("status after the test = %s", alg.Status())
			}
			if _, err := Sign(k, act, message); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type faultySigner struct {
	k      *PrivateKey
	tamper func([]byte) []byte
}

func (f faultySigner) Public() PublicKey { return f.k.Public() }
func (f faultySigner) Sign(ns string, msg []byte) ([]byte, error) {
	s, err := f.k.Sign(ns, msg)
	return f.tamper(s), err
}

// Sign returns no signature that does not verify, whatever the signer did.
func TestSignVerifiesBeforeReturning(t *testing.T) {
	k := newKey(t, MLDSA65)
	for name, tamper := range map[string]func([]byte) []byte{
		"flipped bit": func(s []byte) []byte { s[10] ^= 0x80; return s },
		"empty":       func([]byte) []byte { return nil },
		"other namespace": func([]byte) []byte {
			s, _ := k.Sign(rec, message)
			return s
		},
	} {
		if s, err := Sign(faultySigner{k, tamper}, act, message); err == nil || s != nil {
			t.Errorf("%s: Sign returned a signature", name)
		}
	}
	if _, err := Sign(faultySigner{&PrivateKey{}, func(s []byte) []byte { return s }}, act, message); err == nil {
		t.Error("signed with no public key")
	}
	if _, err := (&PrivateKey{}).Sign(act, message); err == nil {
		t.Error("the zero PrivateKey signed")
	}
	if _, err := Sign(k, strings.Repeat("n", 256), message); err == nil {
		t.Error("signed under an oversized namespace")
	}
}

// Production signing is hedged: two signatures of one message differ, and both
// verify.
func TestSigningIsHedged(t *testing.T) {
	for _, alg := range Algorithms() {
		k := newKey(t, alg)
		s1, err := Sign(k, act, message)
		if err != nil {
			t.Fatal(err)
		}
		s2, err := Sign(k, act, message)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(s1, s2) {
			t.Errorf("%s: two signatures of one message are equal", alg)
		}
	}
}

func TestKeyRoundTrip(t *testing.T) {
	for _, alg := range Algorithms() {
		pub := newKey(t, alg).Public()
		if pub.Algorithm() != alg {
			t.Errorf("algorithm = %s, want %s", pub.Algorithm(), alg)
		}
		got, err := ParseSPKI(pub.SPKI())
		if err != nil {
			t.Fatal(err)
		}
		if !got.Equal(pub) || got.Fingerprint() != pub.Fingerprint() {
			t.Errorf("%s: SPKI does not round-trip", alg)
		}
		if fp := pub.Fingerprint(); !strings.HasPrefix(fp, "sha256:") || len(fp) != 7+64 || strings.ToLower(fp) != fp {
			t.Errorf("fingerprint %q", fp)
		}
	}
	// ML-DSA SPKI agrees with crypto/x509's.
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	pk, err := NewPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pk.Public().SPKI(), der) {
		t.Error("ML-DSA-65 SPKI differs from crypto/x509's")
	}
}

func TestNewKeyRefusesOtherKeys(t *testing.T) {
	m44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	slhPub, slhPriv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128f)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []any{m44, slhPriv, edPriv, nil} {
		if _, err := NewPrivateKey(k); err == nil {
			t.Errorf("NewPrivateKey(%T) accepted", k)
		}
	}
	for _, k := range []any{m44.PublicKey(), slhPub, edPub, nil} {
		if _, err := NewPublicKey(k); err == nil {
			t.Errorf("NewPublicKey(%T) accepted", k)
		}
	}
}

func TestParseSPKIRefuses(t *testing.T) {
	slhKey := newKey(t, SLHDSASHA2128s).Public()
	mlKey := newKey(t, MLDSA65).Public()
	slhRaw := slhKey.slhdsa
	raw, err := slhRaw.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	slhOID := SLHDSASHA2128s.OID()
	spki := func(oid asn1.ObjectIdentifier, params []byte, key []byte, bits int) []byte {
		v := subjectPublicKeyInfo{PublicKey: asn1.BitString{Bytes: key, BitLength: bits}}
		v.Algorithm.Algorithm = oid
		if params != nil {
			v.Algorithm.Parameters = asn1.RawValue{FullBytes: params}
		}
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	if _, err := ParseSPKI(spki(slhOID, nil, raw, 256)); err != nil {
		t.Fatalf("the hand-built SLH-DSA SPKI is refused: %v", err)
	}
	m44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	m44DER, err := x509.MarshalPKIXPublicKey(m44.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	mlDER := mlKey.SPKI()
	// A long-form length for the outer SEQUENCE: the same key, not in DER.
	longForm := append([]byte{0x30, 0x81, byte(len(slhKey.der) - 2)}, slhKey.der[2:]...)
	for name, der := range map[string][]byte{
		"empty":               nil,
		"garbage":             []byte("not a key"),
		"trailing data":       append(slhKey.SPKI(), 0),
		"NULL parameters":     spki(slhOID, []byte{0x05, 0x00}, raw, 256),
		"short key":           spki(slhOID, nil, raw[:31], 248),
		"long key":            spki(slhOID, nil, append(bytes.Clone(raw), 0), 264),
		"padded bit string":   spki(slhOID, nil, append(bytes.Clone(raw), 0), 257),
		"not DER":             longForm,
		"ML-DSA-44":           m44DER,
		"Ed25519":             edDER,
		"truncated ML-DSA":    mlDER[:len(mlDER)-1],
		"ML-DSA OID, SLH key": spki(MLDSA65.OID(), nil, raw, 256),
	} {
		if _, err := ParseSPKI(der); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// OpenSSL 3.6.4 and 4.1.0 wrote these keys and signatures. writ reads the same
// keys, computes the fingerprint `openssl pkey -pubout -outform DER | shasum -a
// 256` gave, and verifies OpenSSL's signatures under the namespace they were
// made with and no other.
func TestOpenSSLFixtures(t *testing.T) {
	msg, err := os.ReadFile(filepath.Join("testdata", "openssl", "message"))
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"3.6.4", "4.1.0"} {
		dir := filepath.Join("testdata", "openssl", version)
		f, err := os.Open(filepath.Join(dir, "fingerprints"))
		if err != nil {
			t.Fatal(err)
		}
		seen := map[Algorithm]bool{}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			name, hexSum, ok := strings.Cut(sc.Text(), " ")
			if !ok {
				t.Fatalf("%s: bad line %q", f.Name(), sc.Text())
			}
			alg, err := ParseAlgorithm(name)
			if err != nil {
				t.Fatal(err)
			}
			seen[alg] = true
			der, err := os.ReadFile(filepath.Join(dir, name+".spki.der"))
			if err != nil {
				t.Fatal(err)
			}
			pub, err := ParseSPKI(der)
			if err != nil {
				t.Fatalf("%s %s: %v", version, name, err)
			}
			if pub.Algorithm() != alg {
				t.Errorf("%s %s: algorithm %s", version, name, pub.Algorithm())
			}
			if got, want := pub.Fingerprint(), "sha256:"+hexSum; got != want {
				t.Errorf("%s %s: fingerprint %s, OpenSSL's %s", version, name, got, want)
			}
			s, err := os.ReadFile(filepath.Join(dir, name+".writ-act.sig"))
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(pub, act, msg, s); err != nil {
				t.Errorf("%s %s: OpenSSL's signature: %v", version, name, err)
			}
			if err := Verify(pub, rec, msg, s); !errors.Is(err, ErrBadSignature) {
				t.Errorf("%s %s: OpenSSL's writ-act@v1 signature under writ-recover@v1: %v", version, name, err)
			}
		}
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if len(seen) != len(Algorithms()) {
			t.Errorf("%s: fixtures for %v, want every algorithm", version, seen)
		}
	}
}
