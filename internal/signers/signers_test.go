package signers

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"

	"github.com/pbleisch/writ/internal/sig"
)

const (
	ns        = "writ-act@v1"
	recoverNS = "writ-recover@v1"
)

func newKey(t *testing.T, alg sig.Algorithm) *sig.PrivateKey {
	t.Helper()
	var lib any
	switch alg {
	case sig.MLDSA65:
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		lib = k
	case sig.SLHDSASHA2128s:
		_, k, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
		if err != nil {
			t.Fatal(err)
		}
		lib = k
	default:
		t.Fatalf("no key generator for %s", alg)
	}
	k, err := sig.NewPrivateKey(lib)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// pub is k's key text, as a signer-list line spells it.
func pub(k *sig.PrivateKey) string { return KeyText(k.Public()) }

func writeSigners(t *testing.T, lines ...string) (string, *Signers) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "signers")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSigners(p)
	if err != nil {
		t.Fatalf("LoadSigners: %v", err)
	}
	return p, s
}

func sign(t *testing.T, k *sig.PrivateKey, namespace string, msg []byte) []byte {
	t.Helper()
	s, err := sig.Sign(k, namespace, msg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// verify is what a reader does with a signed record: the list says whether
// the key may sign for principal under namespace, and the signature is
// checked under that namespace.
func verify(s *Signers, key sig.PublicKey, signature []byte, principal, namespace string, msg []byte) error {
	if err := s.Check(key, principal, namespace); err != nil {
		return err
	}
	return sig.Verify(key, namespace, msg, signature)
}

// A key listed for a principal verifies that principal's records and no one
// else's, under the namespace it signed under, for every algorithm writ
// knows.
func TestCheckAndVerify(t *testing.T) {
	other := newKey(t, sig.MLDSA65)
	for _, alg := range sig.Algorithms() {
		t.Run(string(alg), func(t *testing.T) {
			key := newKey(t, alg)
			_, signers := writeSigners(t,
				"trusted-agent "+pub(key),
				"worker "+pub(other))

			msg := []byte(`{"at":"2026-12-06T00:35:52Z","words":"yes, approve"}`)
			signature := sign(t, key, ns, msg)
			otherSig := sign(t, other, ns, msg)
			tampered := bytes.Replace(msg, []byte("approve"), []byte("apprové"), 1)

			for _, c := range []struct {
				name      string
				key       sig.PublicKey
				sig       []byte
				msg       []byte
				principal string
				namespace string
				want      bool
			}{
				{"the signed act", key.Public(), signature, msg, "trusted-agent", ns, true},
				{"a tampered act", key.Public(), signature, tampered, "trusted-agent", ns, false},
				{"another principal", key.Public(), signature, msg, "worker", ns, false},
				{"another namespace", key.Public(), signature, msg, "trusted-agent", "git", false},
				{"signed by a key not listed for the principal", other.Public(), otherSig, msg, "trusted-agent", ns, false},
			} {
				if got := verify(signers, c.key, c.sig, c.principal, c.namespace, c.msg) == nil; got != c.want {
					t.Errorf("%s: writ says %v, want %v", c.name, got, c.want)
				}
			}
		})
	}
}

func TestNamespacesOptionRestrictsAKey(t *testing.T) {
	key := newKey(t, sig.MLDSA65)
	msg := []byte("act")
	signature := sign(t, key, ns, msg)

	_, narrow := writeSigners(t, `trusted-agent namespaces="git" `+pub(key))
	if err := verify(narrow, key.Public(), signature, "trusted-agent", ns, msg); err == nil {
		t.Error("a key listed only for git verified an act")
	}
	_, wide := writeSigners(t, `trusted-agent namespaces="git,writ-act@*" `+pub(key))
	if err := verify(wide, key.Public(), signature, "trusted-agent", ns, msg); err != nil {
		t.Errorf("a key listed for writ-act@* was refused: %v", err)
	}
}

// Options writ does not implement are refused, not ignored: a list relying on
// valid-before must not be read as a list without it.
func TestUnsupportedSignerOptionsAreRefused(t *testing.T) {
	key := pub(newKey(t, sig.MLDSA65))
	for _, c := range []struct{ line, want string }{
		{`trusted-agent valid-before="20270101" ` + key, "not supported"},
		{`trusted-agent cert-authority ` + key, "not supported"},
		{`first* ` + key, "pattern"},
		{`trusted-agent`, "no key"},
		// writ 0.1's name for the retirement option is not read as retired=.
		{`trusted-agent writ-retired="k1.records" ` + key, "not supported"},
		{`trusted-agent namespaces="git",namespaces="writ-act@v1" ` + key, "twice"},
		{`trusted-agent namespaces=git ` + key, "quoted value"},
		{`trusted-agent namespaces="git ` + key, "unterminated quote"},
		{`trusted-agent ` + key + ` a-comment`, "more fields"},
		{`trusted-agent ` + strings.Fields(key)[0], "no algorithm or no key"},
	} {
		_, err := ParseSigners([]byte(c.line + "\n"))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%.60s...: err = %v, want it to say %q", c.line, err, c.want)
		}
	}
	if _, err := ParseSigners([]byte("# only a comment\n")); err == nil {
		t.Error("accepted a list with no signers")
	}
}

// A power added after keys were listed for any namespace is given only by a
// line that names it: a line with no namespaces= option, or a pattern, does
// not qualify. A key listed on two lines qualifies through either.
func TestCheckExplicitNeedsTheNamespaceByName(t *testing.T) {
	owner := newKey(t, sig.MLDSA65).Public()
	rescue := newKey(t, sig.SLHDSASHA2128s).Public()

	_, s := writeSigners(t,
		"trusted-agent "+KeyText(owner),
		`ledger-recovery namespaces="`+recoverNS+`" `+KeyText(rescue))
	if err := s.CheckExplicit(owner, "trusted-agent", recoverNS); err == nil || !strings.Contains(err.Error(), "by name") {
		t.Errorf("a key listed for any namespace passed as a recovery key: %v", err)
	}
	if err := s.CheckExplicit(rescue, "ledger-recovery", recoverNS); err != nil {
		t.Errorf("the recovery key was refused: %v", err)
	}
	if got := s.ExplicitPrincipals(rescue, recoverNS); len(got) != 1 || got[0] != "ledger-recovery" {
		t.Errorf("ExplicitPrincipals = %q", got)
	}
	if got := s.ExplicitPrincipals(owner, recoverNS); len(got) != 0 {
		t.Errorf("the owner's key is a recovery key for %q", got)
	}

	_, pattern := writeSigners(t, `trusted-agent namespaces="writ-*" `+KeyText(owner))
	if err := pattern.CheckExplicit(owner, "trusted-agent", recoverNS); err == nil {
		t.Error("a pattern passed as naming the namespace")
	}
	_, both := writeSigners(t,
		"trusted-agent "+KeyText(owner),
		`trusted-agent namespaces="writ-act@v1,`+recoverNS+`" `+KeyText(owner))
	if err := both.CheckExplicit(owner, "trusted-agent", recoverNS); err != nil {
		t.Errorf("a key also listed with the namespace by name was refused: %v", err)
	}
	// The plain check reads the first line too: a later line still counts.
	_, narrowFirst := writeSigners(t,
		`trusted-agent namespaces="git" `+KeyText(owner),
		`trusted-agent namespaces="`+recoverNS+`" `+KeyText(owner))
	if err := narrowFirst.Check(owner, "trusted-agent", recoverNS); err != nil {
		t.Errorf("a second line listing the namespace was not read: %v", err)
	}
}

// A recovery key's line must name the recovery namespace: an SLH-DSA key
// listed with no namespaces= option is listed for any namespace, and that
// does not make it a recovery key.
func TestARecoveryLineWithoutNamespacesIsNotARecoveryKey(t *testing.T) {
	rescue := newKey(t, sig.SLHDSASHA2128s)
	_, s := writeSigners(t, "ledger-recovery "+pub(rescue))
	if err := s.CheckExplicit(rescue.Public(), "ledger-recovery", recoverNS); err == nil || !strings.Contains(err.Error(), "by name") {
		t.Errorf("a recovery line without namespaces= passed as a recovery key: %v", err)
	}
	if got := s.ExplicitPrincipals(rescue.Public(), recoverNS); len(got) != 0 {
		t.Errorf("ExplicitPrincipals = %q", got)
	}
	// It is still listed, for any namespace, as the line says.
	if err := s.Check(rescue.Public(), "ledger-recovery", recoverNS); err != nil {
		t.Errorf("the plain check refused a key listed for any namespace: %v", err)
	}
}

// The algorithm token names the algorithm of the key on the line; a line
// whose token and key disagree is refused, as is an algorithm writ does not
// know.
func TestTheAlgorithmMustBeTheKeys(t *testing.T) {
	ml := base64.StdEncoding.EncodeToString(newKey(t, sig.MLDSA65).Public().SPKI())
	slh := base64.StdEncoding.EncodeToString(newKey(t, sig.SLHDSASHA2128s).Public().SPKI())
	for _, c := range []struct{ name, line, want string }{
		{"an ML-DSA key called SLH-DSA", "a slh-dsa-sha2-128s " + ml, "its key is a ml-dsa-65 key"},
		{"an SLH-DSA key called ML-DSA", "a ml-dsa-65 " + slh, "its key is a slh-dsa-sha2-128s key"},
		{"an unknown algorithm", "a ml-dsa-87 " + ml, "unknown signature algorithm"},
		{"an algorithm in capitals", "a ML-DSA-65 " + ml, "unknown signature algorithm"},
		{"a key that is not SPKI", "a ml-dsa-65 " + base64.StdEncoding.EncodeToString([]byte("not a key")), "SubjectPublicKeyInfo"},
		{"a key that is not base64", "a ml-dsa-65 " + ml[:len(ml)-4] + "!!!!", "not standard base64"},
		{"a key in URL base64", "a ml-dsa-65 " + strings.NewReplacer("+", "-", "/", "_").Replace(ml), "not standard base64"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseSigners([]byte(c.line + "\n"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want it to say %q", err, c.want)
			}
		})
	}
}

// writ 0.1's allowed_signers lines get a message that says what changed, not
// a parse error about their fields.
func TestOpenSSHLinesAreRefused(t *testing.T) {
	const ed = "AAAAC3NzaC1lZDI1NTE5AAAAIOPnVA0NLzyKvC2Bp6m0xGLVNy9SFd0Ub2qHH5kYb3oK"
	for _, line := range []string{
		"trusted-agent ssh-ed25519 " + ed + " owner@laptop",
		"trusted-agent ssh-ed25519 " + ed,
		`ledger-recovery namespaces="writ-recover@v1" ssh-ed25519 ` + ed,
		`trusted-agent namespaces="writ-act@v1",writ-retired="k1.records" ssh-ed25519 ` + ed,
		"trusted-agent ecdsa-sha2-nistp256 AAAAE2VjZHNh",
		"trusted-agent sk-ssh-ed25519@openssh.com AAAAGnNr",
		"trusted-agent ssh-rsa AAAAB3NzaC1yc2E",
	} {
		_, err := ParseSigners([]byte(line + "\n"))
		if err == nil || !strings.Contains(err.Error(), "OpenSSH key type") || !strings.Contains(err.Error(), `README "Signer list"`) {
			t.Errorf("%.50s...: err = %v", line, err)
		}
	}
}

// Keys are compared by fingerprint: the list finds a key by the fingerprint a
// record names, and the same key on two lines is one key.
func TestKeysAreComparedByFingerprint(t *testing.T) {
	k1, k2, k3 := newKey(t, sig.MLDSA65).Public(), newKey(t, sig.SLHDSASHA2128s).Public(), newKey(t, sig.MLDSA65).Public()
	_, s := writeSigners(t,
		"a "+KeyText(k1),
		"   b\t"+KeyText(k2),
		`"c, d" `+KeyText(k1))
	for _, k := range []sig.PublicKey{k1, k2} {
		got, ok := s.Key(k.Fingerprint())
		if !ok || !got.Equal(k) {
			t.Errorf("Key(%s) = %v, %v", k.Fingerprint(), got.Fingerprint(), ok)
		}
		if !s.Holds(k) {
			t.Errorf("Holds(%s) is false", k.Fingerprint())
		}
	}
	if _, ok := s.Key(k3.Fingerprint()); ok || s.Holds(k3) {
		t.Error("a key not on the list was found")
	}
	if !s.Lists(k1, "a") || !s.Lists(k1, "d") || s.Lists(k1, "b") || !s.Names("c") || s.Names("e") {
		t.Error("the principals of a key listed on two lines are not read")
	}
	if err := s.Check(k3, "a", ns); err == nil || !strings.Contains(err.Error(), "not on the signer list") || !strings.Contains(err.Error(), k3.Fingerprint()) {
		t.Errorf("Check of an unlisted key: %v", err)
	}
}

// An algorithm writ trusts only for a retired key's records cannot be listed
// in full: a list holding an unretired key of it is refused when it loads,
// and the same key retired is read.
func TestARetiredOnlyAlgorithmMustBeRetired(t *testing.T) {
	old := newKey(t, sig.MLDSA65).Public()
	rescue := newKey(t, sig.SLHDSASHA2128s).Public()
	sig.OverrideStatusForTest(t, sig.MLDSA65, sig.RetiredOnly)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "k1.records"), []byte(recA+".json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "signers")
	write := func(list string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(list), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("trusted-agent " + KeyText(old) + "\n" +
		`ledger-recovery namespaces="writ-recover@v1" ` + KeyText(rescue) + "\n")
	_, err := LoadSigners(file)
	if err == nil || !strings.Contains(err.Error(), "line 1 lists key "+old.Fingerprint()+" of ml-dsa-65, which is retired-only") {
		t.Errorf("an unretired key of a retired-only algorithm: %v", err)
	}

	write(`trusted-agent retired="k1.records" ` + KeyText(old) + "\n" +
		`ledger-recovery namespaces="writ-recover@v1" ` + KeyText(rescue) + "\n")
	s, err := LoadSigners(file)
	if err != nil {
		t.Fatalf("a retired key of a retired-only algorithm: %v", err)
	}
	if r := s.Retired(old); r == nil || !r.Holds(recA+".json") {
		t.Error("the retired key's record set is not read")
	}

	// The rule holds for recovery keys too.
	sig.OverrideStatusForTest(t, sig.SLHDSASHA2128s, sig.RetiredOnly)
	if _, err := LoadSigners(file); err == nil || !strings.Contains(err.Error(), "line 2 lists key "+rescue.Fingerprint()+" of slh-dsa-sha2-128s") {
		t.Errorf("an unretired recovery key of a retired-only algorithm: %v", err)
	}
}
