package ledger

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/sig"
)

// ErrOpenSSHKey is the error for a key file in OpenSSH's format, which writ
// 0.1 signed with through ssh-keygen. writ signs with its own key files now.
var ErrOpenSSHKey = errors.New("this is an OpenSSH key, and writ signs with its own key files: make one with writ keygen")

// SigningKey reads the private key file a writer or the recovery key signs
// with: writ's built-in file signer.
func SigningKey(path string) (*sig.PrivateKey, error) {
	k, err := sig.ReadPrivateKeyFile(path)
	if err != nil && isOpenSSHKey(path) {
		return nil, fmt.Errorf("%s: %w", path, ErrOpenSSHKey)
	}
	return k, err
}

// PublicKeyOf reads a public key file, or the public half of a private key
// file.
func PublicKeyOf(path string) (sig.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return sig.PublicKey{}, err
	}
	if isOpenSSHKey(path) {
		return sig.PublicKey{}, fmt.Errorf("%s: %w", path, ErrOpenSSHKey)
	}
	if bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("-----BEGIN ")) {
		k, err := sig.ReadPrivateKeyFile(path)
		if err != nil {
			return sig.PublicKey{}, err
		}
		return k.Public(), nil
	}
	return sig.ReadPublicKeyFile(path)
}

// isOpenSSHKey reports whether the file at path is an OpenSSH private key or
// an OpenSSH public key line.
func isOpenSSHKey(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	text := strings.TrimLeft(string(data), " \t\r\n")
	if strings.HasPrefix(text, "-----BEGIN OPENSSH PRIVATE KEY-----") {
		return true
	}
	for _, p := range []string{"ssh-", "sk-", "ecdsa-"} {
		if strings.HasPrefix(text, p) {
			return true
		}
	}
	return false
}

// Sign signs a record's canonical bytes with s under namespace, through
// [sig.Sign], which refuses a key whose algorithm can no longer sign and
// verifies the signature before it returns it.
func Sign(s sig.Signer, namespace string, canonical []byte) (act.Sig, error) {
	value, err := sig.Sign(s, namespace, canonical)
	if err != nil {
		return act.Sig{}, err
	}
	return act.NewSig(s.Public(), value), nil
}

// SigningKey reads the writer's configured key. A writer made by writ 0.1
// holds an OpenSSH key, and must be made again.
func (c *Config) SigningKey() (*sig.PrivateKey, error) {
	k, err := SigningKey(c.Key)
	if errors.Is(err, ErrOpenSSHKey) {
		return nil, fmt.Errorf("the writer's key %s is an OpenSSH key, and writ signs with its own key files: re-make the writer with writ init and a key from writ keygen", c.Key)
	}
	return k, err
}
