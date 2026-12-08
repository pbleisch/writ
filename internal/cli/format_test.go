package cli_test

// These are the cut-over's end-to-end checks: writ 0.2 reads only records in
// its own signature envelope and signs only with its own key files, and it
// says so by name when it meets what writ 0.1 wrote.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
)

// openSSHPrivateKey is the start of an OpenSSH private key file, as
// ssh-keygen writes one. writ refuses it by its PEM type before reading on.
const openSSHPrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n"

// A record as writ 0.1 wrote it, its signature an armored SSH signature, is a
// problem on a 0.2 ledger: no reader counts it, and the gate gives no result.
func TestARecordWrittenByWrit01IsAProblem(t *testing.T) {
	l := newLab(t)
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	hash := strings.TrimSpace(l.mustWrit(l.author, "hash", notesDecision).out)

	old := act.Act{V: 2, Kind: act.Grant, Verb: act.Ratify, Entry: notesDecision, Hash: hash, Binder: "corpus@1",
		AtCommit: commit, At: "2026-12-06T09:00:00Z", By: "Alex", RecordedBy: "trusted-agent", Words: "ratified", Source: "chat:old"}
	file := string(act.Record{Act: old, Sig: l.sign(l.key, old.Canonical())}.File())
	i := strings.Index(file, `"sig": {`)
	if i < 0 {
		t.Fatalf("no envelope in\n%s", file)
	}
	file = file[:i] + `"sig": "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQ==\n-----END SSH SIGNATURE-----\n"` + "\n}\n"
	l.pushFile("old-writer", old.Path(), []byte(file))

	gate := l.reader("gate")
	r := l.expect(cli.ExitInvalid, gate, "verify", "--signers", l.signers)
	mustContain(t, "verify", r.out, old.Path(), "writ 0.1")
	l.expect(cli.ExitInvalid, gate, "check", deliverable, "--at", commit, "--signers", l.signers)
	r = l.expect(cli.ExitInvalid, gate, "status", "--signers", l.signers)
	mustContain(t, "status", r.out, "writ 0.1")
}

// writ signs only with its own key files. An OpenSSH key, as a writer made by
// writ 0.1 holds, is refused by name: by init, by a writer configured with
// one, by recover, and by retire-key.
func TestAnOpenSSHKeyIsRefusedEverywhere(t *testing.T) {
	l := newLab(t)
	commit := l.git(l.author, "rev-parse", "HEAD")
	l.approve(deliverable, words)
	sshKey := filepath.Join(l.root, "keys", "id_ed25519")
	if err := os.WriteFile(sshKey, []byte(openSSHPrivateKey), 0o600); err != nil {
		t.Fatal(err)
	}
	l.write(sshKey+".pub", openSSHEd25519Line()+" someone@example\n")

	r := l.expect(cli.ExitError, l.root, "init", "--corpus", l.url, "--dir", filepath.Join(l.root, "other-writer"),
		"--key", sshKey, "--as", "trusted-agent", "--by", "Alex", "--signers", l.signers)
	mustContain(t, "init with an OpenSSH key", r.stderr, "OpenSSH key", "writ keygen --alg ml-dsa-65")

	r = l.expect(cli.ExitError, l.writer, "recover", "set-aside", deliverable, "--key", sshKey,
		"--by", "Alex", "--words", "w", "--source", "s")
	mustContain(t, "recover with an OpenSSH key", r.stderr, "OpenSSH key", "writ keygen")

	gate := l.reader("gate")
	for _, k := range []string{sshKey, sshKey + ".pub"} {
		r = l.expect(cli.ExitError, gate, "retire-key", "--key", k, "--signers", l.signers)
		mustContain(t, "retire-key with "+filepath.Base(k), r.stderr, "OpenSSH key")
	}

	// retire-key takes the key's public key file or its private key file.
	byPub := l.mustWrit(gate, "retire-key", "--key", l.key+".pub", "--signers", l.signers)
	byPriv := l.mustWrit(gate, "retire-key", "--key", l.key, "--signers", l.signers)
	if byPub.out != byPriv.out || !strings.Contains(byPub.out, "acts/") {
		t.Errorf("retire-key lists different records by the public and private key files:\n%s\n%s", byPub.out, byPriv.out)
	}

	// A writer whose configured key is an OpenSSH key records nothing.
	if err := os.Remove(l.key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.key, []byte(openSSHPrivateKey), 0o600); err != nil {
		t.Fatal(err)
	}
	r = l.expect(cli.ExitRefused, l.writer, "ratify", notesDecision, "--words", "ratified", "--source", "chat:notes", "--at", commit)
	mustContain(t, "a writer with an OpenSSH key", r.stderr, "re-make the writer with writ init and a key from writ keygen")
}
