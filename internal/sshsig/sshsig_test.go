package sshsig

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const ns = "writ-act@v1"

func needKeygen(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
}

// keygen makes a throwaway key with no passphrase and returns its private path.
func keygen(t *testing.T, dir, name string, args ...string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	cmd := exec.Command("ssh-keygen", append([]string{"-q", "-N", "", "-C", name, "-f", p}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	return p
}

func pub(t *testing.T, key string) string {
	t.Helper()
	b, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// keygenVerify asks ssh-keygen the same question, so writ's verifier is held
// to OpenSSH's answer rather than to its own reading of the format.
func keygenVerify(t *testing.T, signers, principal, namespace, sig string, msg []byte) bool {
	t.Helper()
	sigFile := filepath.Join(t.TempDir(), "sig")
	if err := os.WriteFile(sigFile, []byte(sig), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", signers, "-I", principal, "-n", namespace, "-s", sigFile)
	cmd.Stdin = bytes.NewReader(msg)
	return cmd.Run() == nil
}

func writeSigners(t *testing.T, lines ...string) (string, *Signers) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSigners(p)
	if err != nil {
		t.Fatalf("LoadSigners: %v", err)
	}
	return p, s
}

// writ and ssh-keygen agree on every case, for every key type the writer is
// likely to hold.
func TestVerifyAgreesWithSSHKeygen(t *testing.T) {
	needKeygen(t)
	dir := t.TempDir()
	other := keygen(t, dir, "other", "-t", "ed25519")

	for _, kt := range []struct {
		name string
		args []string
	}{
		{"ed25519", []string{"-t", "ed25519"}},
		{"ecdsa", []string{"-t", "ecdsa", "-b", "256"}},
		{"rsa", []string{"-t", "rsa", "-b", "2048"}},
	} {
		t.Run(kt.name, func(t *testing.T) {
			key := keygen(t, dir, "supervisor-"+kt.name, kt.args...)
			signersFile, signers := writeSigners(t,
				"trusted-agent "+pub(t, key),
				"worker "+pub(t, other))

			msg := []byte(`{"at":"2026-12-06T00:35:52Z","words":"yes, approve"}`)
			armored, err := Sign(key, ns, msg)
			if err != nil {
				t.Fatal(err)
			}

			tampered := bytes.Replace(msg, []byte("approve"), []byte("apprové"), 1)

			cases := []struct {
				name      string
				msg       []byte
				principal string
				namespace string
				sig       string
				want      bool
			}{
				{"the signed act", msg, "trusted-agent", ns, armored, true},
				{"a tampered act", tampered, "trusted-agent", ns, armored, false},
				{"another principal", msg, "worker", ns, armored, false},
				{"another namespace", msg, "trusted-agent", "git", armored, false},
			}
			otherSig, err := Sign(other, ns, msg)
			if err != nil {
				t.Fatal(err)
			}
			cases = append(cases, struct {
				name      string
				msg       []byte
				principal string
				namespace string
				sig       string
				want      bool
			}{"signed by a key not listed for the principal", msg, "trusted-agent", ns, otherSig, false})

			for _, c := range cases {
				got := verify(signers, c.sig, c.principal, c.namespace, c.msg) == nil
				ref := keygenVerify(t, signersFile, c.principal, c.namespace, c.sig, c.msg)
				if got != c.want || ref != c.want {
					t.Errorf("%s: writ says %v, ssh-keygen says %v, want %v", c.name, got, ref, c.want)
				}
			}
		})
	}
}

func verify(s *Signers, armored, principal, namespace string, msg []byte) error {
	sig, err := Parse(armored)
	if err != nil {
		return err
	}
	if err := s.Check(sig, principal, namespace); err != nil {
		return err
	}
	return sig.Verify(msg, namespace)
}

func TestNamespacesOptionRestrictsAKey(t *testing.T) {
	needKeygen(t)
	key := keygen(t, t.TempDir(), "k", "-t", "ed25519")
	msg := []byte("act")
	armored, err := Sign(key, ns, msg)
	if err != nil {
		t.Fatal(err)
	}

	_, narrow := writeSigners(t, `trusted-agent namespaces="git" `+pub(t, key))
	if err := verify(narrow, armored, "trusted-agent", ns, msg); err == nil {
		t.Error("a key listed only for git verified an act")
	}
	_, wide := writeSigners(t, `trusted-agent namespaces="git,writ-act@*" `+pub(t, key))
	if err := verify(wide, armored, "trusted-agent", ns, msg); err != nil {
		t.Errorf("a key listed for writ-act@* was refused: %v", err)
	}
}

// Options writ does not implement are refused, not ignored: a list relying on
// valid-before must not be read as a list without it.
func TestUnsupportedSignerOptionsAreRefused(t *testing.T) {
	needKeygen(t)
	key := keygen(t, t.TempDir(), "k", "-t", "ed25519")
	for _, line := range []string{
		`trusted-agent valid-before="20270101" ` + pub(t, key),
		`trusted-agent cert-authority ` + pub(t, key),
		`first* ` + pub(t, key),
		`trusted-agent`,
	} {
		if _, err := ParseSigners([]byte(line + "\n")); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
	if _, err := ParseSigners([]byte("# only a comment\n")); err == nil {
		t.Error("accepted a list with no signers")
	}
}

func TestParseRefusesGarbage(t *testing.T) {
	for _, s := range []string{
		"",
		"not a signature",
		armorBegin + "\n!!!\n" + armorEnd,
		armorBegin + "\nU1NIU0lH\n" + armorEnd, // "SSHSIG" and nothing after
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("parsed %q", s)
		}
	}
}

func TestPublicKeyOfReadsEitherHalf(t *testing.T) {
	needKeygen(t)
	key := keygen(t, t.TempDir(), "k", "-t", "ed25519")
	a, err := PublicKeyOf(key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := PublicKeyOf(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(a) != Fingerprint(b) {
		t.Error("the private path and the public path name different keys")
	}
}

// A power added after keys were listed for any namespace is given only by a
// line that names it: a line with no namespaces= option, or a pattern, does
// not qualify. A key listed on two lines qualifies through either.
func TestCheckExplicitNeedsTheNamespaceByName(t *testing.T) {
	needKeygen(t)
	dir := t.TempDir()
	owner := keygen(t, dir, "owner", "-t", "ed25519")
	rescue := keygen(t, dir, "rescue", "-t", "ed25519")
	const recoverNS = "writ-recover@v1"
	msg := []byte("set-aside")
	ownerSig, err := Sign(owner, recoverNS, msg)
	if err != nil {
		t.Fatal(err)
	}
	rescueSig, err := Sign(rescue, recoverNS, msg)
	if err != nil {
		t.Fatal(err)
	}
	check := func(s *Signers, armored, principal string) error {
		sig, err := Parse(armored)
		if err != nil {
			t.Fatal(err)
		}
		return s.CheckExplicit(sig, principal, recoverNS)
	}

	_, s := writeSigners(t,
		"trusted-agent "+pub(t, owner),
		`ledger-recovery namespaces="`+recoverNS+`" `+pub(t, rescue))
	if err := check(s, ownerSig, "trusted-agent"); err == nil || !strings.Contains(err.Error(), "by name") {
		t.Errorf("a key listed for any namespace passed as a recovery key: %v", err)
	}
	if err := check(s, rescueSig, "ledger-recovery"); err != nil {
		t.Errorf("the recovery key was refused: %v", err)
	}
	if got := s.ExplicitPrincipals(mustKey(t, rescueSig), recoverNS); len(got) != 1 || got[0] != "ledger-recovery" {
		t.Errorf("ExplicitPrincipals = %q", got)
	}
	if got := s.ExplicitPrincipals(mustKey(t, ownerSig), recoverNS); len(got) != 0 {
		t.Errorf("the owner's key is a recovery key for %q", got)
	}

	_, pattern := writeSigners(t, `trusted-agent namespaces="writ-*" `+pub(t, owner))
	if err := check(pattern, ownerSig, "trusted-agent"); err == nil {
		t.Error("a pattern passed as naming the namespace")
	}
	_, both := writeSigners(t,
		"trusted-agent "+pub(t, owner),
		`trusted-agent namespaces="writ-act@v1,`+recoverNS+`" `+pub(t, owner))
	if err := check(both, ownerSig, "trusted-agent"); err != nil {
		t.Errorf("a key also listed with the namespace by name was refused: %v", err)
	}
	// The plain check reads the first line too: a later line still counts.
	_, narrowFirst := writeSigners(t,
		`trusted-agent namespaces="git" `+pub(t, owner),
		`trusted-agent namespaces="`+recoverNS+`" `+pub(t, owner))
	sig, _ := Parse(ownerSig)
	if err := narrowFirst.Check(sig, "trusted-agent", recoverNS); err != nil {
		t.Errorf("a second line listing the namespace was not read: %v", err)
	}
}

func mustKey(t *testing.T, armored string) ssh.PublicKey {
	t.Helper()
	sig, err := Parse(armored)
	if err != nil {
		t.Fatal(err)
	}
	return sig.PublicKey
}
