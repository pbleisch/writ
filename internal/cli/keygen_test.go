package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/cli"
	"github.com/pbleisch/writ/internal/sig"
	"github.com/pbleisch/writ/internal/signers"
)

func runKeygen(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := cli.Run(append([]string{"keygen"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

// writ keygen makes keys of both algorithms: a private key only its owner
// can read, and a .pub line whose key parses as SPKI, matches the private
// key and fills the signer-list line it prints.
func TestKeygenMakesKeysOfBothAlgorithms(t *testing.T) {
	for _, alg := range []sig.Algorithm{sig.MLDSA65, sig.SLHDSASHA2128s} {
		t.Run(string(alg), func(t *testing.T) {
			key := filepath.Join(t.TempDir(), "key")
			code, out, errs := runKeygen(t, "--alg", string(alg), "--out", key)
			if code != cli.ExitOK {
				t.Fatalf("keygen exited %d: %s", code, errs)
			}
			fi, err := os.Stat(key)
			if err != nil {
				t.Fatal(err)
			}
			if perm := fi.Mode().Perm(); perm != 0o600 {
				t.Errorf("private key mode %04o, want 0600", perm)
			}
			priv, err := sig.ReadPrivateKeyFile(key)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(key + ".pub")
			if err != nil {
				t.Fatal(err)
			}
			line := strings.TrimSuffix(string(data), "\n")
			name, b64, _ := strings.Cut(line, " ")
			if name != string(alg) {
				t.Errorf(".pub names %q, want %s", name, alg)
			}
			pub, err := sig.ParsePublicKey(line)
			if err != nil {
				t.Fatal(err)
			}
			spki, err := sig.ParseSPKI(pub.SPKI())
			if err != nil {
				t.Fatalf("ParseSPKI: %v", err)
			}
			if spki.Algorithm() != alg || spki.Fingerprint() != priv.Public().Fingerprint() {
				t.Errorf(".pub holds %s %s, want the private key's %s", spki.Algorithm(), spki.Fingerprint(), priv.Public().Fingerprint())
			}
			if !strings.Contains(out, "fingerprint: "+pub.Fingerprint()+"\n") {
				t.Errorf("output lacks the fingerprint:\n%s", out)
			}
			template := "<principal> " + string(alg) + " " + b64
			if !strings.Contains(out, "\n"+template+"\n") {
				t.Fatalf("output lacks the signer-list line %q:\n%s", template, out)
			}
			list, err := signers.ParseSigners([]byte(strings.Replace(template, "<principal>", "alex", 1) + "\n"))
			if err != nil {
				t.Fatalf("the signer-list line does not parse: %v", err)
			}
			if _, ok := list.Key(pub.Fingerprint()); !ok {
				t.Error("the signer list does not hold the key")
			}

			code, again, errs := runKeygen(t, "--public", key)
			if code != cli.ExitOK {
				t.Fatalf("keygen --public exited %d: %s", code, errs)
			}
			if again != string(data) {
				t.Errorf("keygen --public printed %q, want the .pub line %q", again, data)
			}
		})
	}
}

// Every refusal exits 2 and writes nothing.
func TestKeygenRefusals(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pubOnly := filepath.Join(dir, "pubonly")
	if err := os.WriteFile(pubOnly+".pub", []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(dir, "fresh")
	cases := map[string][]string{
		"no --alg":            {"--out", fresh},
		"no --out":            {"--alg", "ml-dsa-65"},
		"unknown algorithm":   {"--alg", "ed25519", "--out", fresh},
		"existing key file":   {"--alg", "ml-dsa-65", "--out", existing},
		"existing .pub file":  {"--alg", "ml-dsa-65", "--out", pubOnly},
		"extra argument":      {"--alg", "ml-dsa-65", "--out", fresh, "extra"},
		"--public with --alg": {"--public", existing, "--alg", "ml-dsa-65"},
		"--public not a key":  {"--public", existing},
		"--public no file":    {"--public", filepath.Join(dir, "missing")},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if code, _, errs := runKeygen(t, args...); code != cli.ExitError {
				t.Errorf("exited %d, want %d: %s", code, cli.ExitError, errs)
			}
		})
	}
	t.Run("retired-only algorithm", func(t *testing.T) {
		sig.OverrideStatusForTest(t, sig.MLDSA65, sig.RetiredOnly)
		code, _, errs := runKeygen(t, "--alg", "ml-dsa-65", "--out", fresh)
		if code != cli.ExitError || !strings.Contains(errs, "retired-only") {
			t.Errorf("exited %d, want %d with retired-only: %s", code, cli.ExitError, errs)
		}
	})
	for _, f := range []string{fresh, fresh + ".pub"} {
		if _, err := os.Lstat(f); err == nil {
			t.Errorf("a refusal wrote %s", f)
		}
	}
	if data, _ := os.ReadFile(existing); string(data) != "keep\n" {
		t.Errorf("a refusal changed %s", existing)
	}
}
