package sig

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// A private key file is unencrypted PKCS#8 (RFC 5208) in PEM, type
// "PRIVATE KEY", readable by its owner only. An ML-DSA-65 key is in the
// seed-only form of RFC 9881; an SLH-DSA-SHA2-128s key is RFC 9909's 64-byte
// private key. These are the files `openssl genpkey` writes, except that
// OpenSSL writes ML-DSA keys in a form holding both the seed and the expanded
// key unless asked for the seed-only form.
//
// A public key file, conventionally the private key file's name with ".pub"
// added, is one line: the algorithm's name, a space, and the base64 of the
// key's SubjectPublicKeyInfo DER. That line is the key text a signer list
// takes.

const (
	pemPrivateKey          = "PRIVATE KEY"
	pemEncryptedPrivateKey = "ENCRYPTED PRIVATE KEY"

	// maxKeyFile bounds what writ reads from a key file. The largest valid
	// one, an ML-DSA-65 public key file, is under 3 KiB.
	maxKeyFile = 64 << 10
)

// oneAsymmetricKey is PKCS#8's PrivateKeyInfo, with RFC 5958's optional
// fields, so a key that has them can be refused by name.
type oneAsymmetricKey struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes asn1.RawValue `asn1:"optional,tag:0"`
	PublicKey  asn1.RawValue `asn1:"optional,tag:1"`
}

// privateKeyInfo is the PKCS#8 writ writes: version 0, no attributes, no
// public key.
type privateKeyInfo struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// GenerateKey makes a new private key of alg. It refuses an algorithm whose
// keys can no longer sign.
func GenerateKey(alg Algorithm) (*PrivateKey, error) {
	if _, ok := lookup(alg); !ok {
		return nil, fmt.Errorf("generate key: unknown signature algorithm %q", alg)
	}
	if st := alg.Status(); st != Current {
		return nil, fmt.Errorf("generate key: %s is %s: its keys can no longer sign", alg, st)
	}
	switch alg {
	case MLDSA65:
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, fmt.Errorf("generate key: %w", err)
		}
		return NewPrivateKey(k)
	case SLHDSASHA2128s:
		_, k, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
		if err != nil {
			return nil, fmt.Errorf("generate key: %w", err)
		}
		return NewPrivateKey(&k)
	}
	panic("sig: no implementation for " + string(alg))
}

// ReadPrivateKeyFile reads a private key file. The key it returns is writ's
// built-in file signer: a [Signer] that signs hedged.
//
// It refuses a file that its group or others can read or write, as ssh does,
// an encrypted key, any PEM type but "PRIVATE KEY", an algorithm writ does not
// know, and anything but the one DER encoding of the key.
func ReadPrivateKeyFile(path string) (*PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("private key %s: not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("private key %s: permissions %04o are too open: a private key file must be readable by its owner only (chmod 600 %s)",
			path, perm, path)
	}
	data, err := readBounded(f)
	if err != nil {
		return nil, fmt.Errorf("private key %s: %w", path, err)
	}
	k, err := parsePrivateKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("private key %s: %w", path, err)
	}
	return k, nil
}

// WritePrivateKeyFile writes k to a new private key file, mode 0600. It
// refuses to replace a file that exists.
func WritePrivateKeyFile(path string, k *PrivateKey) error {
	der, err := marshalPKCS8(k)
	if err != nil {
		return fmt.Errorf("private key %s: %w", path, err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Bytes: der})
	if err := writeNew(path, data, 0o600); err != nil {
		return fmt.Errorf("private key %s: %w", path, err)
	}
	return nil
}

// FormatPublicKey is pub's key text, "<algorithm> <base64 SPKI DER>", the
// line of a public key file.
func FormatPublicKey(pub PublicKey) string {
	return string(pub.alg) + " " + base64.StdEncoding.EncodeToString(pub.der)
}

// ParsePublicKey reads key text that [FormatPublicKey] wrote. The algorithm
// it names must be the key's own.
func ParsePublicKey(text string) (PublicKey, error) {
	name, b64, ok := strings.Cut(text, " ")
	if !ok {
		return PublicKey{}, errors.New("public key: want \"<algorithm> <base64 SubjectPublicKeyInfo>\"")
	}
	alg, err := ParseAlgorithm(name)
	if err != nil {
		return PublicKey{}, fmt.Errorf("public key: %w", err)
	}
	// The base64 decoder skips line breaks; key text has none.
	if strings.ContainsAny(b64, "\r\n") {
		return PublicKey{}, errors.New("public key: key text is one line")
	}
	if strings.ContainsAny(b64, " \t") {
		return PublicKey{}, errors.New("public key: key text is the algorithm and the key, separated by one space, and nothing else")
	}
	der, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return PublicKey{}, fmt.Errorf("public key: not base64: %w", err)
	}
	pub, err := ParseSPKI(der)
	if err != nil {
		return PublicKey{}, err
	}
	if pub.alg != alg {
		return PublicKey{}, fmt.Errorf("public key: the key text names %s, but the key is %s", alg, pub.alg)
	}
	return pub, nil
}

// ReadPublicKeyFile reads a public key file: one line of key text, ended by a
// newline.
func ReadPublicKeyFile(path string) (PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return PublicKey{}, fmt.Errorf("public key: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := readBounded(f)
	if err != nil {
		return PublicKey{}, fmt.Errorf("public key %s: %w", path, err)
	}
	line, ok := bytes.CutSuffix(data, []byte("\n"))
	if !ok {
		return PublicKey{}, fmt.Errorf("public key %s: the file must be one line, ended by a newline", path)
	}
	pub, err := ParsePublicKey(string(line))
	if err != nil {
		return PublicKey{}, fmt.Errorf("%s: %w", path, err)
	}
	return pub, nil
}

// WritePublicKeyFile writes pub to a new public key file, mode 0644. It
// refuses to replace a file that exists.
func WritePublicKeyFile(path string, pub PublicKey) error {
	if pub.isZero() {
		return fmt.Errorf("public key %s: no key", path)
	}
	if err := writeNew(path, []byte(FormatPublicKey(pub)+"\n"), 0o644); err != nil {
		return fmt.Errorf("public key %s: %w", path, err)
	}
	return nil
}

// parsePrivateKeyPEM reads the text of a private key file.
func parsePrivateKeyPEM(data []byte) (*PrivateKey, error) {
	if !bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("-----BEGIN ")) {
		return nil, errors.New("not a PEM file")
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, errors.New("not a PEM file")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("trailing data after the PEM block")
	}
	switch block.Type {
	case pemPrivateKey:
	case pemEncryptedPrivateKey:
		return nil, errors.New("the key is encrypted, and writ reads only unencrypted keys, protected by the file's permissions; " +
			"write an unencrypted copy, mode 0600, with: openssl pkey -in <encrypted key> -out <new key>")
	default:
		return nil, fmt.Errorf("PEM type %q: a writ key file is PKCS#8, PEM type %q", block.Type, pemPrivateKey)
	}
	if len(block.Headers) > 0 {
		return nil, errors.New("the PEM block has headers; a writ key file has none")
	}
	return parsePKCS8(block.Bytes)
}

// parsePKCS8 reads a private key from PKCS#8 DER.
func parsePKCS8(der []byte) (*PrivateKey, error) {
	var info oneAsymmetricKey
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil {
		return nil, fmt.Errorf("not PKCS#8: %w", err)
	}
	if len(rest) > 0 {
		return nil, errors.New("trailing data after the PKCS#8")
	}
	if info.Version != 0 {
		return nil, fmt.Errorf("PKCS#8 version %d; writ reads version 0", info.Version)
	}
	if len(info.Attributes.FullBytes) > 0 {
		return nil, errors.New("the PKCS#8 has attributes; a writ key has none")
	}
	if len(info.PublicKey.FullBytes) > 0 {
		return nil, errors.New("the PKCS#8 holds a public key; a writ key does not")
	}
	alg, ok := byOID(info.Algorithm.Algorithm)
	if !ok {
		return nil, fmt.Errorf("unknown algorithm %s", info.Algorithm.Algorithm)
	}
	if len(info.Algorithm.Parameters.FullBytes) > 0 {
		return nil, fmt.Errorf("%s keys have no parameters field", alg.name)
	}

	var k *PrivateKey
	switch alg.name {
	case MLDSA65:
		// crypto/x509 reads only the seed-only form, and its refusal of the
		// form OpenSSL writes by default names the command that converts it.
		lib, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, err
		}
		mk, ok := lib.(*mldsa.PrivateKey)
		if !ok || mk.PublicKey().Parameters() != mldsa.MLDSA65() {
			return nil, fmt.Errorf("%s PKCS#8 holds a %T", alg.name, lib)
		}
		if k, err = NewPrivateKey(mk); err != nil {
			return nil, err
		}
	case SLHDSASHA2128s:
		if k, err = parseSLHDSA(info.PrivateKey); err != nil {
			return nil, err
		}
	default:
		panic("sig: no implementation for " + string(alg.name))
	}
	again, err := marshalPKCS8(k)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(der, again) {
		return nil, errors.New("the PKCS#8 is not in its DER encoding")
	}
	return k, nil
}

// parseSLHDSA reads an SLH-DSA-SHA2-128s private key: SK.seed, SK.prf,
// PK.seed and PK.root, 16 bytes each (FIPS 205, RFC 9909). It refuses a key
// whose PK.root is not the one its seeds make, which would sign signatures
// that never verify.
func parseSLHDSA(raw []byte) (*PrivateKey, error) {
	const n = 16
	if len(raw) != 4*n {
		return nil, fmt.Errorf("%s private keys are %d bytes; this one is %d", SLHDSASHA2128s, 4*n, len(raw))
	}
	_, made, err := slhdsa.GenerateKey(bytes.NewReader(raw[:3*n]), slhdsa.SHA2_128s)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", SLHDSASHA2128s, err)
	}
	b, err := made.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", SLHDSASHA2128s, err)
	}
	if !bytes.Equal(b, raw) {
		return nil, fmt.Errorf("%s: the private key's public half does not match its seeds", SLHDSASHA2128s)
	}
	return NewPrivateKey(&made)
}

// marshalPKCS8 encodes k as PKCS#8 DER: for ML-DSA-65 the seed-only form,
// 54 bytes; for SLH-DSA-SHA2-128s RFC 9909's form, 84 bytes.
func marshalPKCS8(k *PrivateKey) ([]byte, error) {
	switch k.pub.alg {
	case MLDSA65:
		return x509.MarshalPKCS8PrivateKey(k.mldsa)
	case SLHDSASHA2128s:
		raw, err := k.slhdsa.MarshalBinary()
		if err != nil {
			return nil, err
		}
		return asn1.Marshal(privateKeyInfo{
			Algorithm:  pkix.AlgorithmIdentifier{Algorithm: SLHDSASHA2128s.OID()},
			PrivateKey: raw,
		})
	case "":
		return nil, errors.New("no private key")
	}
	panic("sig: no implementation for " + string(k.pub.alg))
}

// readBounded reads a key file, refusing one larger than any key file.
func readBounded(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxKeyFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxKeyFile {
		return nil, fmt.Errorf("larger than %d bytes, so not a key file", maxKeyFile)
	}
	return data, nil
}

// writeNew writes data to a new file of the given mode. It refuses to replace
// a file that exists, and it removes what it wrote if writing fails.
func writeNew(path string, data []byte, mode fs.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, fs.ErrExist) {
		return errors.New("the file exists; writ does not replace a key file")
	}
	if err != nil {
		return err
	}
	// The umask may have taken bits away; set the mode exactly.
	err = f.Chmod(mode)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
