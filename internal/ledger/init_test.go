package ledger

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The push ssh must offer the push key alone, whatever the user's ssh config
// and agent hold: a "Host *" IdentityFile once made init push as someone else.
func TestSSHCommandUsesOnlyThePushKey(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("no ssh")
	}
	key := filepath.Join(t.TempDir(), "deploy key's")
	if err := os.WriteFile(key, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// git runs core.sshCommand through the shell with its arguments appended;
	// ssh -G prints the configuration that connection would use, including
	// any IdentityFile the user's ssh config adds.
	cmd := exec.Command("sh", "-c", sshCommand(key)+` -G "$@"`, "sh", "forge.example")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ssh -G: %v", err)
	}
	var ids []string
	got := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(line, " ")
		if k == "identityfile" {
			ids = append(ids, v)
		}
		got[k] = v
	}
	if len(ids) != 1 || ids[0] != key {
		t.Errorf("identity files = %q, want only %q", ids, key)
	}
	if got["identitiesonly"] != "yes" {
		t.Errorf("identitiesonly = %q, want yes", got["identitiesonly"])
	}
	if got["identityagent"] != "none" {
		t.Errorf("identityagent = %q, want none", got["identityagent"])
	}
}
