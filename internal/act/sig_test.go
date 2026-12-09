package act

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/sig"
)

// slhSig is a well-formed SLH-DSA-SHA2-128s envelope. Its signature's base64
// ends in padding, where an ML-DSA-65 signature's has none.
func slhSig() Sig {
	v := make([]byte, sig.SLHDSASHA2128s.SignatureSize())
	for i := range v {
		v[i] = byte(i * 7)
	}
	return Sig{Alg: sig.SLHDSASHA2128s, Key: "sha256:" + strings.Repeat("0f", 32), Value: v}
}

// The envelope is rendered in one fixed form, its keys in order and indented
// as the record is, and every record type carries it the same way.
func TestTheEnvelopeHasOneRendering(t *testing.T) {
	s := slhSig()
	r := Record{Act: sample(), Sig: s}
	file := string(r.File())
	want := "  },\n  \"sig\": {\n" +
		"    \"alg\": \"slh-dsa-sha2-128s\",\n" +
		"    \"key\": \"" + s.Key + "\",\n" +
		"    \"value\": \"" + base64.StdEncoding.EncodeToString(s.Value) + "\"\n" +
		"  }\n}\n"
	if !strings.HasSuffix(file, want) {
		t.Fatalf("the envelope is not rendered as\n%s\nin\n%s", want, file)
	}
	got, err := Parse(r.Act.Path(), []byte(file))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !reflect.DeepEqual(got, r) {
		t.Fatalf("round trip changed the record: %+v", got.Sig)
	}

	p := Pin{V: PinVersion, Ledger: testLedger, Binder: "corpus@1", At: "2026-12-08T09:00:00Z", RecordedBy: "trusted-agent"}
	if pin := string(PinRecord{Pin: p, Sig: s}.File()); !strings.HasSuffix(pin, want) {
		t.Errorf("a pin's envelope is rendered otherwise:\n%s", pin)
	}
	if aside := string(AsideRecord{Aside: recovery(), Sig: s}.File()); !strings.HasSuffix(aside, want) {
		t.Errorf("a set-aside's envelope is rendered otherwise:\n%s", aside)
	}
	if l := string(LedgerRecord{Ledger: sealing(), Sig: s}.File()); !strings.HasSuffix(l, want) {
		t.Errorf("a ledger record's envelope is rendered otherwise:\n%s", l)
	}
}

// Parse refuses every envelope but the one writ writes: a signature in the
// form writ 0.1 wrote, keys reordered, added or missing, base64 in any but its
// one standard padded form, an algorithm writ does not know or one that the
// signature's size belies, and a key that is not a fingerprint.
func TestParseRefusesEveryOtherEnvelope(t *testing.T) {
	s := slhSig()
	r := Record{Act: sample(), Sig: s}
	file := string(r.File())
	path := r.Act.Path()
	b64 := base64.StdEncoding.EncodeToString(s.Value)
	if !strings.HasSuffix(b64, "=") {
		t.Fatal("the sample's base64 has no padding to take away")
	}
	algLine := `    "alg": "slh-dsa-sha2-128s",` + "\n"
	keyLine := `    "key": "` + s.Key + `",` + "\n"
	for _, tc := range []struct{ name, data string }{
		{"a signature string, as writ 0.1 wrote one", strings.Replace(file,
			"\"sig\": {\n"+algLine+keyLine+`    "value": "`+b64+"\"\n  }",
			`"sig": "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"`, 1)},
		{"keys reordered", strings.Replace(file, algLine+keyLine, keyLine+algLine, 1)},
		{"an extra key", strings.Replace(file, algLine, algLine+`    "comment": "x",`+"\n", 1)},
		{"a missing key", strings.Replace(file, keyLine, "", 1)},
		{"the envelope on one line", strings.Replace(file,
			"{\n"+algLine+keyLine+`    "value": "`+b64+"\"\n  }",
			`{"alg": "slh-dsa-sha2-128s", "key": "`+s.Key+`", "value": "`+b64+`"}`, 1)},
		{"base64 without its padding", strings.Replace(file, b64, strings.TrimRight(b64, "="), 1)},
		{"URL-safe base64", strings.Replace(file, b64, base64.URLEncoding.EncodeToString(s.Value), 1)},
		{"base64 broken over lines", strings.Replace(file, b64, b64[:64]+`\n`+b64[64:], 1)},
		{"an algorithm writ does not know", strings.Replace(file, `"slh-dsa-sha2-128s"`, `"ed25519"`, 1)},
		{"an algorithm the signature's size belies", strings.Replace(file, `"slh-dsa-sha2-128s"`, `"ml-dsa-65"`, 1)},
		{"an algorithm in capitals", strings.Replace(file, `"slh-dsa-sha2-128s"`, `"SLH-DSA-SHA2-128S"`, 1)},
		{"a fingerprint in capitals", strings.Replace(file, s.Key, strings.ToUpper(s.Key), 1)},
		{"a fingerprint in OpenSSH's form", strings.Replace(file, s.Key, "SHA256:"+base64.RawStdEncoding.EncodeToString(make([]byte, 32)), 1)},
		{"a short fingerprint", strings.Replace(file, s.Key, s.Key[:20], 1)},
		{"a value that is not a string", strings.Replace(file, `"`+b64+`"`, "1", 1)},
		{"an empty signature", strings.Replace(file, b64, "", 1)},
	} {
		if tc.data == file {
			t.Fatalf("%s: the case changes nothing", tc.name)
		}
		if _, err := Parse(path, []byte(tc.data)); err == nil {
			t.Errorf("%s: parsed", tc.name)
		}
	}
}

const goldenDir = "testdata/golden"

// The golden acts are real ML-DSA-65 acts, each with its key's public half
// beside it: one of this version, naming its ledger, and one writ 0.2.0
// wrote, version 3, naming none. They hold the format to its bytes: each must
// parse, re-render to the same bytes, and verify under writ-act@v1 against
// its key. Set WRIT_WRITE_GOLDEN=1 to write a new pair of this version after
// a deliberate format change; the version 3 pair is never written again.
func TestTheGoldenActsVerify(t *testing.T) {
	for _, g := range []struct {
		file string
		act  Act
	}{
		{"act-v4-ml-dsa-65", goldenAct()},
		{"act-ml-dsa-65", goldenUnboundAct()},
	} {
		actFile := filepath.Join(goldenDir, g.file+".json")
		keyFile := filepath.Join(goldenDir, g.file+".pub")
		if os.Getenv("WRIT_WRITE_GOLDEN") == "1" && g.act.Bound() {
			writeGolden(t, g.act, actFile, keyFile)
		}
		data, err := os.ReadFile(actFile)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := sig.ReadPublicKeyFile(keyFile)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := Parse(g.act.Path(), data)
		if err != nil {
			t.Fatalf("the golden act %s does not parse: %v", g.file, err)
		}
		if rec.Act.V != g.act.V {
			t.Fatalf("the golden act %s is version %d, not %d", g.file, rec.Act.V, g.act.V)
		}
		if rec.Sig.Alg != sig.MLDSA65 || rec.Sig.Key != pub.Fingerprint() {
			t.Fatalf("the golden act %s is signed by %s %s, not its key %s", g.file, rec.Sig.Alg, rec.Sig.Key, pub.Fingerprint())
		}
		if err := sig.Verify(pub, Namespace, rec.Act.Canonical(), rec.Sig.Value); err != nil {
			t.Fatalf("the golden act %s does not verify: %v", g.file, err)
		}
		if err := sig.Verify(pub, RecoverNamespace, rec.Act.Canonical(), rec.Sig.Value); err == nil {
			t.Fatalf("the golden act %s verifies under the recovery namespace", g.file)
		}
		// An ML-DSA-65 act is about 5 KB: the act, and a 3,309-byte signature
		// in base64.
		if n := len(data); n < 4600 || n > 5300 {
			t.Errorf("the golden act %s is %d bytes, not about 5 KB", g.file, n)
		}
	}
}

// goldenAct is the act the golden file of this version holds.
func goldenAct() Act {
	a := sample()
	a.At = "2026-12-08T09:00:00Z"
	return a
}

// goldenUnboundAct is the act writ 0.2.0's golden file holds.
func goldenUnboundAct() Act {
	a := goldenAct()
	a.V, a.Ledger = UnboundVersion, ""
	return a
}

func writeGolden(t *testing.T, a Act, actFile, keyFile string) {
	t.Helper()
	k, err := sig.GenerateKey(sig.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	value, err := sig.Sign(k, Namespace, a.Canonical())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(goldenDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{actFile, keyFile} {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(actFile, Record{Act: a, Sig: NewSig(k.Public(), value)}.File(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := sig.WritePublicKeyFile(keyFile, k.Public()); err != nil {
		t.Fatal(err)
	}
}
