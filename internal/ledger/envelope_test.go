package ledger

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/rules"
	"github.com/pbleisch/writ/internal/sig"
)

// A reader looks a record's key up on the signer list by the fingerprint its
// envelope names, and the envelope's algorithm must be that key's. Without a
// list there is no key to check a signature against, so none is checked.
func TestAReaderChecksTheEnvelopeAgainstTheList(t *testing.T) {
	w := newAsideWorld(t)
	good := w.act("deliverable:a", act.Approve, "trusted-agent", w.owner)
	trust := Trust{Signers: w.signers}
	if l := w.admit(trust); len(l.Problems) != 0 || len(l.Records) != 1 {
		t.Fatalf("a good act: problems %v, %d records", l.Problems, len(l.Records))
	}

	rec := w.l.Records[0]
	for name, tc := range map[string]struct {
		edit func(*act.Sig)
		want string
	}{
		"an algorithm that is not the key's": {
			func(s *act.Sig) {
				s.Alg, s.Value = sig.SLHDSASHA2128s, make([]byte, sig.SLHDSASHA2128s.SignatureSize())
			},
			"the signature names algorithm slh-dsa-sha2-128s, and the signer list's key " + rec.Sig.Key + " is ml-dsa-65",
		},
		"a key the list does not hold": {
			func(s *act.Sig) { s.Key = "sha256:" + strings.Repeat("00", 32) },
			"key sha256:" + strings.Repeat("00", 32) + " is not on the signer list",
		},
		"another listed key": {
			func(s *act.Sig) {
				pub, err := PublicKeyOf(w.scanner)
				if err != nil {
					t.Fatal(err)
				}
				s.Key = pub.Fingerprint()
			},
			"is on the signer list but not for trusted-agent",
		},
		"a changed signature": {
			func(s *act.Sig) {
				s.Value = append([]byte(nil), s.Value...)
				s.Value[0] ^= 1
			},
			"signature does not verify",
		},
	} {
		bad := rec
		tc.edit(&bad.Sig)
		why, err := trust.Act(bad)
		if err == nil || !strings.Contains(err.Error(), tc.want) || why != "" {
			t.Errorf("%s: %q, %v; want an error saying %q", name, why, err, tc.want)
		}
		if why, err := (Trust{}).Act(bad); err != nil || why != "" {
			t.Errorf("%s, read with no signer list: %q, %v; want no check", name, why, err)
		}
	}

	// Under rules, a stranger's record is left out, not a problem.
	r, err := rules.Parse([]byte("default trusted-agent\n"))
	if err != nil {
		t.Fatal(err)
	}
	stranger := rec
	stranger.Act.RecordedBy = "stranger"
	stranger.Sig.Key = "sha256:" + strings.Repeat("00", 32)
	why, err := Trust{Signers: w.signers, Rules: r}.Act(stranger)
	if err != nil || !strings.Contains(why, "neither of which the signer list names") {
		t.Errorf("a stranger's act under rules: %q, %v", why, err)
	}
	if problemAt(w.admit(trust), good) != "" {
		t.Error("the good act became a problem")
	}
}

// An OpenSSH key, as writ 0.1's writers and signer lists used, is refused by
// name wherever writ reads a key file.
func TestAnOpenSSHKeyIsRefusedByName(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "id_ed25519")
	pub := priv + ".pub"
	if err := os.WriteFile(priv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pub, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDJ1 someone\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SigningKey(priv); !errors.Is(err, ErrOpenSSHKey) {
		t.Errorf("SigningKey of an OpenSSH private key: %v", err)
	}
	for _, f := range []string{priv, pub} {
		if _, err := PublicKeyOf(f); !errors.Is(err, ErrOpenSSHKey) {
			t.Errorf("PublicKeyOf %s: %v", filepath.Base(f), err)
		}
	}
	cfg := &Config{Key: priv}
	if _, err := cfg.SigningKey(); err == nil || !strings.Contains(err.Error(), "re-make the writer with writ init and a key from writ keygen") {
		t.Errorf("a writer with an OpenSSH key: %v", err)
	}

	// writ's own key files, private and public, give the same key.
	w := filepath.Join(dir, "writ-key")
	keygen(t, sig.MLDSA65, w)
	k, err := SigningKey(w)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{w, w + ".pub"} {
		got, err := PublicKeyOf(f)
		if err != nil || !got.Equal(k.Public()) {
			t.Errorf("PublicKeyOf %s: %v, %v", filepath.Base(f), got.Fingerprint(), err)
		}
	}
}
