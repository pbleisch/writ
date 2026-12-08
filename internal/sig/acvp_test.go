package sig

import (
	"bytes"
	"compress/gzip"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// The NIST ACVP known-answer vectors in testdata/acvp; PROVENANCE says where
// each came from.

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	d, err := hex.DecodeString(s)
	*h = d
	return err
}

type acvpFile struct {
	Algorithm  string `json:"algorithm"`
	Mode       string `json:"mode"`
	TestGroups []struct {
		TgID               int    `json:"tgId"`
		ParameterSet       string `json:"parameterSet"`
		SignatureInterface string `json:"signatureInterface"`
		PreHash            string `json:"preHash"`
		Deterministic      *bool  `json:"deterministic"`
		Tests              []struct {
			TcID       int      `json:"tcId"`
			PK         hexBytes `json:"pk"`
			Seed       hexBytes `json:"seed"`
			SK         hexBytes `json:"sk"`
			Message    hexBytes `json:"message"`
			Context    hexBytes `json:"context"`
			Signature  hexBytes `json:"signature"`
			TestPassed *bool    `json:"testPassed"`
			Reason     string   `json:"reason"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func loadACVP(t *testing.T, name, parameterSet string) acvpFile {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "acvp", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var v acvpFile
	if err := json.NewDecoder(zr).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if len(v.TestGroups) != 1 {
		t.Fatalf("%s: %d test groups, want 1", name, len(v.TestGroups))
	}
	g := v.TestGroups[0]
	if g.ParameterSet != parameterSet || g.SignatureInterface != "external" || g.PreHash != "pure" {
		t.Fatalf("%s: group %d is %s %s %s", name, g.TgID, g.ParameterSet, g.SignatureInterface, g.PreHash)
	}
	if len(g.Tests) == 0 {
		t.Fatalf("%s: no tests", name)
	}
	return v
}

// acvpPublicKey reads a raw ACVP public key through NewPublicKey, so the
// vectors also cover the SPKI encoding.
func acvpPublicKey(t *testing.T, alg Algorithm, raw []byte) PublicKey {
	t.Helper()
	var lib any
	switch alg {
	case MLDSA65:
		k, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			t.Fatal(err)
		}
		lib = k
	case SLHDSASHA2128s:
		k := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
		if err := k.UnmarshalBinary(raw); err != nil {
			t.Fatal(err)
		}
		lib = k
	}
	pub, err := NewPublicKey(lib)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

var acvpSets = []struct {
	alg            Algorithm
	parameterSet   string
	sigGen, sigVer string
	privateKey     func(t *testing.T, seed, sk []byte) any
}{
	{
		alg:          MLDSA65,
		parameterSet: "ML-DSA-65",
		sigGen:       "ML-DSA-65-sigGen.json.gz",
		sigVer:       "ML-DSA-65-sigVer.json.gz",
		privateKey: func(t *testing.T, seed, _ []byte) any {
			k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
			if err != nil {
				t.Fatal(err)
			}
			return k
		},
	},
	{
		alg:          SLHDSASHA2128s,
		parameterSet: "SLH-DSA-SHA2-128s",
		sigGen:       "SLH-DSA-SHA2-128s-sigGen.json.gz",
		sigVer:       "SLH-DSA-SHA2-128s-sigVer.json.gz",
		privateKey: func(t *testing.T, _, sk []byte) any {
			k := slhdsa.PrivateKey{ID: slhdsa.SHA2_128s}
			if err := k.UnmarshalBinary(sk); err != nil {
				t.Fatal(err)
			}
			return k
		},
	},
}

func TestACVPSigVer(t *testing.T) {
	for _, set := range acvpSets {
		t.Run(set.parameterSet, func(t *testing.T) {
			v := loadACVP(t, set.sigVer, set.parameterSet)
			var passed, failed int
			for _, tc := range v.TestGroups[0].Tests {
				t.Run(fmt.Sprint(tc.TcID), func(t *testing.T) {
					if tc.TestPassed == nil {
						t.Fatal("no testPassed")
					}
					pub := acvpPublicKey(t, set.alg, tc.PK)
					err := verify(pub, string(tc.Context), tc.Message, tc.Signature)
					if (err == nil) != *tc.TestPassed {
						t.Fatalf("verify = %v; want testPassed %v (%s)", err, *tc.TestPassed, tc.Reason)
					}
					if len(tc.Context) > 0 {
						if err2 := Verify(pub, string(tc.Context), tc.Message, tc.Signature); (err2 == nil) != (err == nil) {
							t.Fatalf("Verify = %v; verify = %v", err2, err)
						}
					}
				})
				if *tc.TestPassed {
					passed++
				} else {
					failed++
				}
			}
			if passed == 0 || failed == 0 {
				t.Errorf("%d passing and %d failing vectors; want some of each", passed, failed)
			}
		})
	}
}

func TestACVPSigGen(t *testing.T) {
	for _, set := range acvpSets {
		t.Run(set.parameterSet, func(t *testing.T) {
			v := loadACVP(t, set.sigGen, set.parameterSet)
			if d := v.TestGroups[0].Deterministic; d == nil || !*d {
				t.Fatal("not a deterministic group")
			}
			for _, tc := range v.TestGroups[0].Tests {
				t.Run(fmt.Sprint(tc.TcID), func(t *testing.T) {
					k, err := NewPrivateKey(set.privateKey(t, tc.Seed, tc.SK))
					if err != nil {
						t.Fatal(err)
					}
					if want := acvpPublicKey(t, set.alg, tc.PK); !k.Public().Equal(want) {
						t.Fatal("the private key's public key is not the vector's")
					}
					k.deterministic = true
					got, err := k.Sign(string(tc.Context), tc.Message)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(got, tc.Signature) {
						t.Fatal("signature differs from the vector's")
					}
					if len(tc.Context) > 0 {
						got, err := Sign(k, string(tc.Context), tc.Message)
						if err != nil {
							t.Fatal(err)
						}
						if !bytes.Equal(got, tc.Signature) {
							t.Fatal("Sign's signature differs from the vector's")
						}
					}
				})
			}
		})
	}
}
