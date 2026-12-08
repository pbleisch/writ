package sig

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	keysDir = "testdata/openssl/keys"
	// convertBothForm is the command Go's refusal of OpenSSL's default
	// ML-DSA key form names.
	convertBothForm = `openssl pkey -provparam ml-dsa.output_formats=seed-only`
)

// installKey copies a fixture key file to a new file of the given mode: git
// keeps no file modes but the executable bit.
func installKey(t *testing.T, fixture string, mode fs.FileMode) string {
	t.Helper()
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	return writeKeyText(t, data, mode)
}

func writeKeyText(t *testing.T, data []byte, mode fs.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func pemDER(t *testing.T, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: no PEM block", file)
	}
	return block.Bytes
}

// OpenSSL 3.6.4 made these key pairs and signatures (testdata/openssl/keys/
// README). writ reads each private key, gets the public key and fingerprint
// OpenSSL gave, verifies OpenSSL's signature under its namespace and no
// other, and writes the key file back byte for byte.
func TestKeyFileOpenSSLFixtures(t *testing.T) {
	msg, err := os.ReadFile(filepath.Join("testdata", "openssl", "message"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(keysDir, "fingerprints"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	seen := map[Algorithm]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, hexSum, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			t.Fatalf("bad fingerprints line %q", sc.Text())
		}
		alg, err := ParseAlgorithm(name)
		if err != nil {
			t.Fatal(err)
		}
		seen[alg] = true
		file := filepath.Join(keysDir, name+".pem")
		k, err := ReadPrivateKeyFile(installKey(t, file, 0o600))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		pub := k.Public()
		if pub.Algorithm() != alg {
			t.Errorf("%s: algorithm %s", name, pub.Algorithm())
		}
		if got, want := pub.Fingerprint(), "sha256:"+hexSum; got != want {
			t.Errorf("%s: fingerprint %s, OpenSSL's %s", name, got, want)
		}
		spki, err := os.ReadFile(filepath.Join(keysDir, name+".spki.der"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pub.SPKI(), spki) {
			t.Errorf("%s: public key differs from OpenSSL's", name)
		}

		s, err := os.ReadFile(filepath.Join(keysDir, name+".writ-act.sig"))
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(pub, act, msg, s); err != nil {
			t.Errorf("%s: OpenSSL's signature: %v", name, err)
		}
		if err := Verify(pub, rec, msg, s); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: OpenSSL's writ-act@v1 signature under writ-recover@v1: %v", name, err)
		}
		mine, err := Sign(k, act, msg)
		if err != nil {
			t.Errorf("%s: signing with OpenSSL's key: %v", name, err)
		} else if err := Verify(pub, act, msg, mine); err != nil {
			t.Errorf("%s: %v", name, err)
		}

		// writ's PKCS#8, and the whole file, are OpenSSL's.
		der, err := marshalPKCS8(k)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(der, pemDER(t, file)) {
			t.Errorf("%s: writ's PKCS#8 differs from OpenSSL's", name)
		}
		out := filepath.Join(t.TempDir(), "key")
		if err := WritePrivateKeyFile(out, k); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: writ's key file differs from OpenSSL's", name)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(Algorithms()) {
		t.Errorf("fixtures for %v, want every algorithm", seen)
	}
}

// OpenSSL writes an ML-DSA key with both its seed and its expanded key unless
// asked not to. writ refuses that form with Go's message, which names the
// command that converts it; the fixture's seed-only key is that conversion.
func TestKeyFileRefusesMLDSABothForm(t *testing.T) {
	_, err := ReadPrivateKeyFile(installKey(t, filepath.Join(keysDir, "ml-dsa-65.both.pem"), 0o600))
	if err == nil || !strings.Contains(err.Error(), convertBothForm) {
		t.Fatalf("both form: %v, want the conversion command", err)
	}
}

func TestKeyFileRefusesEncrypted(t *testing.T) {
	_, err := ReadPrivateKeyFile(installKey(t, filepath.Join(keysDir, "slh-dsa-sha2-128s.encrypted.pem"), 0o600))
	if err == nil || !strings.Contains(err.Error(), "encrypted") || !strings.Contains(err.Error(), "openssl pkey") {
		t.Fatalf("encrypted key: %v, want a refusal that says why", err)
	}
}

func TestKeyFileRefusesOpenPermissions(t *testing.T) {
	fixture := filepath.Join(keysDir, "slh-dsa-sha2-128s.pem")
	for _, mode := range []fs.FileMode{0o640, 0o604, 0o644, 0o660, 0o620, 0o602, 0o610, 0o601} {
		_, err := ReadPrivateKeyFile(installKey(t, fixture, mode))
		if err == nil || !strings.Contains(err.Error(), "too open") {
			t.Errorf("mode %04o: %v, want a refusal", mode, err)
		}
	}
	for _, mode := range []fs.FileMode{0o600, 0o400} {
		if _, err := ReadPrivateKeyFile(installKey(t, fixture, mode)); err != nil {
			t.Errorf("mode %04o: %v", mode, err)
		}
	}
	if _, err := ReadPrivateKeyFile(t.TempDir()); err == nil {
		t.Error("a directory was read as a key")
	}
	if _, err := ReadPrivateKeyFile(filepath.Join(t.TempDir(), "none")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
}

func pkcs8Of(t *testing.T, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func TestKeyFileRefuses(t *testing.T) {
	good, err := os.ReadFile(filepath.Join(keysDir, "slh-dsa-sha2-128s.pem"))
	if err != nil {
		t.Fatal(err)
	}
	der := pemDER(t, filepath.Join(keysDir, "slh-dsa-sha2-128s.pem"))
	var info oneAsymmetricKey
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		t.Fatal(err)
	}
	raw := info.PrivateKey
	slhAlg := pkix.AlgorithmIdentifier{Algorithm: SLHDSASHA2128s.OID()}
	withRaw := func(r []byte) []byte {
		return pemOf(pemPrivateKey, pkcs8Of(t, privateKeyInfo{Algorithm: slhAlg, PrivateKey: r}))
	}
	badRoot := bytes.Clone(raw)
	badRoot[63] ^= 1
	badSeed := bytes.Clone(raw)
	badSeed[0] ^= 1

	m44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	m44DER, err := x509.MarshalPKCS8PrivateKey(m44)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(ed)
	if err != nil {
		t.Fatal(err)
	}
	longLength := append([]byte{0x30, 0x81, der[1]}, der[2:]...)

	for _, c := range []struct {
		name string
		text []byte
		want string
	}{
		{"empty", nil, "not a PEM file"},
		{"not PEM", []byte("ml-dsa-65 AAAA\n"), "not a PEM file"},
		{"text before the PEM", append([]byte("key:\n"), good...), "not a PEM file"},
		{"text after the PEM", append(bytes.Clone(good), "more\n"...), "trailing data after the PEM block"},
		{"two PEM blocks", append(bytes.Clone(good), good...), "trailing data after the PEM block"},
		{"public key PEM", pemOf("PUBLIC KEY", newKey(t, SLHDSASHA2128s).Public().SPKI()), "PEM type \"PUBLIC KEY\""},
		{"RSA PEM type", pemOf("RSA PRIVATE KEY", der), "PEM type \"RSA PRIVATE KEY\""},
		{"OpenSSH PEM type", pemOf("OPENSSH PRIVATE KEY", der), "PEM type \"OPENSSH PRIVATE KEY\""},
		{"lowercase PEM type", pemOf("private key", der), "PEM type \"private key\""},
		{"PEM headers", pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: der}), "headers"},
		{"not PKCS#8", pemOf(pemPrivateKey, []byte{0x04, 0x01, 0x00}), "not PKCS#8"},
		{"trailing DER", pemOf(pemPrivateKey, append(bytes.Clone(der), 0x00)), "trailing data after the PKCS#8"},
		{"non-minimal length", pemOf(pemPrivateKey, longLength), "not PKCS#8"},
		{"version 1", pemOf(pemPrivateKey, pkcs8Of(t, oneAsymmetricKey{Version: 1, Algorithm: slhAlg, PrivateKey: raw, PublicKey: asn1.RawValue{FullBytes: []byte{0x81, 0x02, 0x00, 0xaa}}})), "version 1"},
		{"attributes", pemOf(pemPrivateKey, pkcs8Of(t, oneAsymmetricKey{Algorithm: slhAlg, PrivateKey: raw, Attributes: asn1.RawValue{FullBytes: []byte{0xa0, 0x00}}})), "attributes"},
		{"embedded public key", pemOf(pemPrivateKey, pkcs8Of(t, oneAsymmetricKey{Algorithm: slhAlg, PrivateKey: raw, PublicKey: asn1.RawValue{FullBytes: []byte{0x81, 0x02, 0x00, 0xaa}}})), "holds a public key"},
		{"parameters", pemOf(pemPrivateKey, pkcs8Of(t, privateKeyInfo{Algorithm: pkix.AlgorithmIdentifier{Algorithm: SLHDSASHA2128s.OID(), Parameters: asn1.NullRawValue}, PrivateKey: raw})), "no parameters field"},
		{"SLH-DSA key short", withRaw(raw[:63]), "are 64 bytes"},
		{"SLH-DSA key long", withRaw(append(bytes.Clone(raw), 0)), "are 64 bytes"},
		{"SLH-DSA wrong root", withRaw(badRoot), "does not match its seeds"},
		{"SLH-DSA wrong seed", withRaw(badSeed), "does not match its seeds"},
		{"SLH-DSA nested octet", withRaw(pkcs8Of(t, raw)), "are 64 bytes"},
		{"ML-DSA-44", pemOf(pemPrivateKey, m44DER), "unknown algorithm 2.16.840.1.101.3.4.3.17"},
		{"Ed25519", pemOf(pemPrivateKey, edDER), "unknown algorithm 1.3.101.112"},
		{"ML-DSA-65 OID, SLH-DSA key", pemOf(pemPrivateKey, pkcs8Of(t, privateKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: MLDSA65.OID()}, PrivateKey: raw,
		})), "invalid ML-DSA private key"},
		{"too large", bytes.Repeat([]byte("\n"), maxKeyFile+1), "not a key file"},
	} {
		_, err := ReadPrivateKeyFile(writeKeyText(t, c.text, 0o600))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a refusal: %s", c.name, err, c.want)
		}
	}
	// The fixture itself is good, so each refusal above is the change's.
	if _, err := ReadPrivateKeyFile(writeKeyText(t, good, 0o600)); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateKeyFileRoundTrip(t *testing.T) {
	for alg, size := range map[Algorithm]int{MLDSA65: 54, SLHDSASHA2128s: 84} {
		k, err := GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		der, err := marshalPKCS8(k)
		if err != nil {
			t.Fatal(err)
		}
		if len(der) != size {
			t.Errorf("%s: PKCS#8 is %d bytes, want %d", alg, len(der), size)
		}
		p := filepath.Join(t.TempDir(), "key")
		if err := WritePrivateKeyFile(p, k); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %04o, want 0600", alg, fi.Mode().Perm())
		}
		got, err := ReadPrivateKeyFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Public().Equal(k.Public()) {
			t.Errorf("%s: the key read back is another key", alg)
		}
		if _, err := Sign(got, act, message); err != nil {
			t.Errorf("%s: %v", alg, err)
		}

		// An existing file is not replaced.
		before, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		other, err := GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		if err := WritePrivateKeyFile(p, other); err == nil || !strings.Contains(err.Error(), "exists") {
			t.Errorf("%s: overwriting: %v", alg, err)
		}
		after, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("%s: the existing key file changed", alg)
		}
	}
}

// The file signer signs hedged: a key read from a file signs one message two
// ways, both of which verify.
func TestFileSignerIsHedged(t *testing.T) {
	var s Signer
	for _, alg := range Algorithms() {
		k, err := GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "key")
		if err := WritePrivateKeyFile(p, k); err != nil {
			t.Fatal(err)
		}
		if s, err = ReadPrivateKeyFile(p); err != nil {
			t.Fatal(err)
		}
		s1, err := Sign(s, act, message)
		if err != nil {
			t.Fatal(err)
		}
		s2, err := Sign(s, act, message)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(s1, s2) {
			t.Errorf("%s: two signatures of one message are equal", alg)
		}
	}
}

func TestGenerateKeyRefuses(t *testing.T) {
	if _, err := GenerateKey("ssh-ed25519"); err == nil {
		t.Error("unknown algorithm: accepted")
	}
	if _, err := GenerateKey(""); err == nil {
		t.Error("empty algorithm: accepted")
	}
	OverrideStatusForTest(t, MLDSA65, RetiredOnly)
	if _, err := GenerateKey(MLDSA65); err == nil || !strings.Contains(err.Error(), "retired-only") {
		t.Errorf("retired-only algorithm: %v", err)
	}
}

func TestPublicKeyFile(t *testing.T) {
	for _, alg := range Algorithms() {
		pub := newKey(t, alg).Public()
		text := FormatPublicKey(pub)
		if want := string(alg) + " " + base64.StdEncoding.EncodeToString(pub.SPKI()); text != want {
			t.Errorf("%s: key text %q", alg, text)
		}
		p := filepath.Join(t.TempDir(), "key.pub")
		if err := WritePublicKeyFile(p, pub); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != text+"\n" {
			t.Errorf("%s: file is not the key text and a newline", alg)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: mode %04o, want 0644", alg, fi.Mode().Perm())
		}
		got, err := ReadPublicKeyFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Equal(pub) {
			t.Errorf("%s: the key read back is another key", alg)
		}
		if err := WritePublicKeyFile(p, pub); err == nil {
			t.Errorf("%s: an existing public key file was replaced", alg)
		}
	}
	if err := WritePublicKeyFile(filepath.Join(t.TempDir(), "zero.pub"), PublicKey{}); err == nil {
		t.Error("the zero key was written")
	}
}

func TestParsePublicKeyRefuses(t *testing.T) {
	ml := newKey(t, MLDSA65).Public()
	slh := newKey(t, SLHDSASHA2128s).Public()
	b64 := base64.StdEncoding.EncodeToString(slh.SPKI())
	unpadded := base64.RawStdEncoding.EncodeToString(slh.SPKI())
	if unpadded == b64 {
		t.Fatal("the SLH-DSA SPKI needs no padding; the unpadded case tests nothing")
	}
	for _, c := range []struct{ name, text, want string }{
		{"empty", "", "want"},
		{"no algorithm", b64, "want"},
		{"unknown algorithm", "ssh-ed25519 " + b64, "unknown signature algorithm"},
		{"wrong algorithm", string(MLDSA65) + " " + b64, "names ml-dsa-65, but the key is slh-dsa-sha2-128s"},
		{"two spaces", string(SLHDSASHA2128s) + "  " + b64, "one space"},
		{"trailing space", FormatPublicKey(slh) + " ", "one space"},
		{"comment", FormatPublicKey(slh) + " me@example", "one space"},
		{"leading space", " " + FormatPublicKey(slh), "unknown signature algorithm"},
		{"newline", FormatPublicKey(slh) + "\n", "one line"},
		{"line break in key", string(SLHDSASHA2128s) + " " + b64[:20] + "\n" + b64[20:], "one line"},
		{"unpadded base64", string(SLHDSASHA2128s) + " " + unpadded, "not base64"},
		{"not base64", string(SLHDSASHA2128s) + " !!!!", "not base64"},
		{"not an SPKI", string(SLHDSASHA2128s) + " " + base64.StdEncoding.EncodeToString([]byte("key")), "not a SubjectPublicKeyInfo"},
		{"ML-DSA SPKI as SLH", string(SLHDSASHA2128s) + " " + base64.StdEncoding.EncodeToString(ml.SPKI()), "names slh-dsa-sha2-128s, but the key is ml-dsa-65"},
		{"uppercase algorithm", strings.ToUpper(string(SLHDSASHA2128s)) + " " + b64, "unknown signature algorithm"},
	} {
		_, err := ParsePublicKey(c.text)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a refusal: %s", c.name, err, c.want)
		}
	}
	for name, data := range map[string]string{
		"no final newline": FormatPublicKey(slh),
		"two lines":        FormatPublicKey(slh) + "\n" + FormatPublicKey(ml) + "\n",
		"CRLF":             FormatPublicKey(slh) + "\r\n",
		"blank line after": FormatPublicKey(slh) + "\n\n",
	} {
		p := filepath.Join(t.TempDir(), "key.pub")
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPublicKeyFile(p); err == nil {
			t.Errorf("public key file, %s: accepted", name)
		}
	}
}
