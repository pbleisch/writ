// Package sshsig verifies OpenSSH signatures (the SSHSIG format that
// `ssh-keygen -Y sign` writes) without ssh-keygen, so a reader such as CI needs
// only the writ binary. Signing goes through ssh-keygen, because the writer's
// key may live in an agent or on a security key.
//
// The format is OpenSSH's PROTOCOL.sshsig: a blob carrying the public key, the
// namespace, a hash algorithm and a signature over
//
//	"SSHSIG" || string(namespace) || string(reserved) || string(hash_alg) || string(H(message))
package sshsig

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	magic      = "SSHSIG"
	sigVersion = 1
	armorBegin = "-----BEGIN SSH SIGNATURE-----"
	armorEnd   = "-----END SSH SIGNATURE-----"
)

// Signature is one parsed SSHSIG.
type Signature struct {
	PublicKey ssh.PublicKey
	Namespace string
	HashAlg   string
	reserved  []byte
	sig       *ssh.Signature
}

// Parse reads an armored signature.
func Parse(armored string) (*Signature, error) {
	text := strings.TrimSpace(armored)
	if !strings.HasPrefix(text, armorBegin) || !strings.HasSuffix(text, armorEnd) {
		return nil, errors.New("not an armored SSH signature")
	}
	body := strings.TrimSuffix(strings.TrimPrefix(text, armorBegin), armorEnd)
	blob, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return nil, fmt.Errorf("signature is not base64: %w", err)
	}

	r := &reader{b: blob}
	if string(r.fixed(len(magic))) != magic {
		return nil, errors.New("signature does not start with SSHSIG")
	}
	if v := r.uint32(); v != sigVersion {
		return nil, fmt.Errorf("signature version %d is not %d", v, sigVersion)
	}
	pub := r.str()
	ns := r.str()
	reserved := r.str()
	hashAlg := r.str()
	sigBlob := r.str()
	if r.err != nil {
		return nil, fmt.Errorf("signature is truncated: %w", r.err)
	}
	if len(r.b) != 0 {
		return nil, errors.New("signature has trailing bytes")
	}

	key, err := ssh.ParsePublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("signature's public key: %w", err)
	}
	s, err := parseSig(sigBlob)
	if err != nil {
		return nil, err
	}
	return &Signature{PublicKey: key, Namespace: string(ns), HashAlg: string(hashAlg), reserved: reserved, sig: s}, nil
}

// parseSig reads the inner SSH signature: a format name, a blob, and for a
// security key a flags byte and a counter, which ssh keeps in Rest.
func parseSig(b []byte) (*ssh.Signature, error) {
	r := &reader{b: b}
	format := r.str()
	blob := r.str()
	if r.err != nil {
		return nil, fmt.Errorf("inner signature: %w", r.err)
	}
	return &ssh.Signature{Format: string(format), Blob: blob, Rest: r.b}, nil
}

// Verify checks the signature over message under namespace, with the public
// key the signature carries. Whether that key is one the reader trusts is the
// caller's question: see Signers.
func (s *Signature) Verify(message []byte, namespace string) error {
	if s.Namespace != namespace {
		return fmt.Errorf("signed under namespace %q, not %q", s.Namespace, namespace)
	}
	var digest []byte
	switch s.HashAlg {
	case "sha512":
		d := sha512.Sum512(message)
		digest = d[:]
	case "sha256":
		d := sha256.Sum256(message)
		digest = d[:]
	default:
		return fmt.Errorf("hash algorithm %q is not sha256 or sha512", s.HashAlg)
	}
	if s.sig.Format == ssh.KeyAlgoRSA {
		// OpenSSH refuses SHA-1 RSA signatures in SSHSIG, and so does writ.
		return errors.New("an ssh-rsa (SHA-1) signature is not accepted; sign with rsa-sha2-512")
	}

	var signed bytes.Buffer
	signed.WriteString(magic)
	writeStr(&signed, []byte(s.Namespace))
	writeStr(&signed, s.reserved)
	writeStr(&signed, []byte(s.HashAlg))
	writeStr(&signed, digest)

	if err := s.PublicKey.Verify(signed.Bytes(), s.sig); err != nil {
		return fmt.Errorf("the signature does not match: %w", err)
	}
	return nil
}

// Fingerprint is the key's SHA256 fingerprint, as ssh-keygen -l prints it.
func Fingerprint(k ssh.PublicKey) string { return ssh.FingerprintSHA256(k) }

func writeStr(b *bytes.Buffer, s []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	b.Write(n[:])
	b.Write(s)
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) fixed(n int) []byte {
	if r.err != nil {
		return nil
	}
	if len(r.b) < n {
		r.err = errors.New("short read")
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) uint32() uint32 {
	b := r.fixed(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *reader) str() []byte {
	n := r.uint32()
	if r.err != nil {
		return nil
	}
	if uint64(n) > uint64(len(r.b)) {
		r.err = errors.New("string longer than the data")
		return nil
	}
	return r.fixed(int(n))
}
