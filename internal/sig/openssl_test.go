package sig

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// requireOpenSSL is the environment variable that makes a missing OpenSSL 3.5
// or later a failure rather than a skip, for the CI job that installs one.
const requireOpenSSL = "WRIT_TEST_REQUIRE_OPENSSL"

// openssl finds an OpenSSL on PATH that has ML-DSA and SLH-DSA: 3.5 or later.
// Without one the test skips, unless requireOpenSSL is set.
func openssl(t *testing.T) string {
	t.Helper()
	skip := t.Skipf
	if os.Getenv(requireOpenSSL) != "" {
		skip = t.Fatalf
	}
	bin, err := exec.LookPath("openssl")
	if err != nil {
		skip("no openssl on PATH; the live OpenSSL round trips need OpenSSL 3.5 or later")
		return ""
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		skip("%s version: %v", bin, err)
		return ""
	}
	m := regexp.MustCompile(`^OpenSSL (\d+)\.(\d+)\.`).FindStringSubmatch(string(out))
	if m == nil {
		skip("%s is %q; the live OpenSSL round trips need OpenSSL 3.5 or later", bin, strings.TrimSpace(string(out)))
		return ""
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major < 3 || major == 3 && minor < 5 {
		skip("%s is %q; the live OpenSSL round trips need OpenSSL 3.5 or later", bin, strings.TrimSpace(string(out)))
		return ""
	}
	t.Logf("using %s: %s", bin, strings.TrimSpace(string(out)))
	return bin
}

// run runs OpenSSL and returns its standard output.
func run(t *testing.T, bin string, args ...string) []byte {
	t.Helper()
	out, err := runErr(bin, args...)
	if err != nil {
		t.Fatalf("openssl %s: %v", strings.Join(args, " "), err)
	}
	return out
}

func runErr(bin string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, errors.New(err.Error() + ": " + strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// opensslName is OpenSSL's name for an algorithm.
var opensslName = map[Algorithm]string{
	MLDSA65:        "ML-DSA-65",
	SLHDSASHA2128s: "SLH-DSA-SHA2-128s",
}

// writ makes a key and a signature; OpenSSL reads the key file and the public
// key file and verifies the signature under its namespace and no other.
func TestOpenSSLReadsWritKeys(t *testing.T) {
	bin := openssl(t)
	for _, alg := range Algorithms() {
		dir := t.TempDir()
		k, err := GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		keyFile := filepath.Join(dir, "key")
		if err := WritePrivateKeyFile(keyFile, k); err != nil {
			t.Fatal(err)
		}
		if err := WritePublicKeyFile(keyFile+".pub", k.Public()); err != nil {
			t.Fatal(err)
		}
		msgFile := filepath.Join(dir, "message")
		if err := os.WriteFile(msgFile, message, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Sign(k, act, message)
		if err != nil {
			t.Fatal(err)
		}
		sigFile := filepath.Join(dir, "sig")
		if err := os.WriteFile(sigFile, s, 0o600); err != nil {
			t.Fatal(err)
		}

		// OpenSSL reads the private key as the algorithm, with writ's public key.
		text := run(t, bin, "pkey", "-in", keyFile, "-noout", "-text")
		if !strings.Contains(string(text), opensslName[alg]) {
			t.Errorf("%s: openssl pkey -text does not name %s:\n%s", alg, opensslName[alg], text)
		}
		if got := run(t, bin, "pkey", "-in", keyFile, "-pubout", "-outform", "DER"); !bytes.Equal(got, k.Public().SPKI()) {
			t.Errorf("%s: OpenSSL's public key of writ's key file differs from writ's", alg)
		}

		// OpenSSL verifies with the key from the public key file.
		pub, err := ReadPublicKeyFile(keyFile + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		spkiFile := filepath.Join(dir, "spki.der")
		if err := os.WriteFile(spkiFile, pub.SPKI(), 0o600); err != nil {
			t.Fatal(err)
		}
		verify := func(namespace string) error {
			_, err := runErr(bin, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", spkiFile,
				"-in", msgFile, "-sigfile", sigFile, "-pkeyopt", "context-string:"+namespace)
			return err
		}
		if err := verify(act); err != nil {
			t.Errorf("%s: OpenSSL does not verify writ's signature: %v", alg, err)
		}
		if err := verify(rec); err == nil {
			t.Errorf("%s: OpenSSL verified writ's writ-act@v1 signature under writ-recover@v1", alg)
		}
	}
}

// OpenSSL makes a key and a signature; writ reads the key file, gets OpenSSL's
// public key, verifies the signature under its namespace and no other, and
// writes the key file back byte for byte.
func TestWritReadsOpenSSLKeys(t *testing.T) {
	bin := openssl(t)
	for _, alg := range Algorithms() {
		dir := t.TempDir()
		keyFile := filepath.Join(dir, "key")
		args := []string{"genpkey", "-algorithm", opensslName[alg], "-out", keyFile}
		if alg == MLDSA65 {
			args = append(args, "-provparam", "ml-dsa.output_formats=seed-only")
		}
		run(t, bin, args...)
		if err := os.Chmod(keyFile, 0o600); err != nil {
			t.Fatal(err)
		}
		msgFile := filepath.Join(dir, "message")
		if err := os.WriteFile(msgFile, message, 0o600); err != nil {
			t.Fatal(err)
		}
		sigFile := filepath.Join(dir, "sig")
		run(t, bin, "pkeyutl", "-sign", "-rawin", "-inkey", keyFile, "-in", msgFile,
			"-pkeyopt", "context-string:"+act, "-out", sigFile)

		k, err := ReadPrivateKeyFile(keyFile)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if got := run(t, bin, "pkey", "-in", keyFile, "-pubout", "-outform", "DER"); !bytes.Equal(got, k.Public().SPKI()) {
			t.Errorf("%s: writ's public key of OpenSSL's key file differs from OpenSSL's", alg)
		}
		s, err := os.ReadFile(sigFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(k.Public(), act, message, s); err != nil {
			t.Errorf("%s: OpenSSL's signature: %v", alg, err)
		}
		if err := Verify(k.Public(), rec, message, s); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: OpenSSL's writ-act@v1 signature under writ-recover@v1: %v", alg, err)
		}
		out := filepath.Join(dir, "again")
		if err := WritePrivateKeyFile(out, k); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(keyFile)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: writ's key file differs from OpenSSL's", alg)
		}
	}
}

// OpenSSL's default ML-DSA key form is refused, and the command the refusal
// names converts it to a key writ reads.
func TestOpenSSLMLDSABothForm(t *testing.T) {
	bin := openssl(t)
	dir := t.TempDir()
	both := filepath.Join(dir, "both")
	run(t, bin, "genpkey", "-algorithm", opensslName[MLDSA65], "-out", both)
	if err := os.Chmod(both, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateKeyFile(both); err == nil || !strings.Contains(err.Error(), convertBothForm) {
		t.Fatalf("both form: %v, want the conversion command", err)
	}
	seed := filepath.Join(dir, "seed")
	run(t, bin, "pkey", "-in", both, "-provparam", "ml-dsa.output_formats=seed-only", "-out", seed)
	if err := os.Chmod(seed, 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := ReadPrivateKeyFile(seed)
	if err != nil {
		t.Fatal(err)
	}
	if got := run(t, bin, "pkey", "-in", both, "-pubout", "-outform", "DER"); !bytes.Equal(got, k.Public().SPKI()) {
		t.Error("the converted key is another key")
	}
}
