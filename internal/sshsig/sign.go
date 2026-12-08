package sshsig

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Sign signs message under namespace with ssh-keygen. keyFile is a private key
// file, or a public key file whose private half is held by ssh-agent or a
// security key; ssh-keygen decides which.
func Sign(keyFile, namespace string, message []byte) (string, error) {
	cmd := exec.Command("ssh-keygen", "-Y", "sign", "-q", "-f", keyFile, "-n", namespace)
	cmd.Stdin = bytes.NewReader(message)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("ssh-keygen -Y sign: %s", msg)
	}
	return stdout.String(), nil
}

// PublicKeyOf reads the public half of a signing key: the file itself when it
// is a public key, or the .pub file beside a private key.
func PublicKeyOf(keyFile string) (ssh.PublicKey, error) {
	for _, candidate := range []string{keyFile, keyFile + ".pub"} {
		data, err := os.ReadFile(candidate)
		if err != nil {
			continue
		}
		if k, _, _, _, err := ssh.ParseAuthorizedKey(data); err == nil {
			return k, nil
		}
	}
	return nil, fmt.Errorf("no public key in %s or %s.pub", keyFile, keyFile)
}
