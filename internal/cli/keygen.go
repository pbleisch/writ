package cli

import (
	"errors"
	"io/fs"
	"os"
	"strings"

	"github.com/pbleisch/writ/internal/sig"
	"github.com/pbleisch/writ/internal/signers"
)

const keygenUsage = "usage: writ keygen --alg <algorithm> --out <file> | writ keygen --public <private key>"

// keygen makes a signing key: a private key file, mode 0600, and beside it
// <file>.pub, the key text a signer list takes. It is the person's or the
// operator's command, never an agent's. --alg has no default: a writer's key
// and a recovery key use different algorithms.
func (a *app) keygen(args []string) error {
	var alg, out, public string
	flags := newFlags("keygen", a)
	flags.StringVar(&alg, "alg", "", "the key's algorithm (required): ml-dsa-65 for a writer, slh-dsa-sha2-128s for a recovery key")
	flags.StringVar(&out, "out", "", "the private key file to write, which must not exist; the public key goes to <file>.pub")
	flags.StringVar(&public, "public", "", "print the public key line of this private key file, and write nothing")
	pos, err := parse(flags, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return exit(ExitError, "%s", keygenUsage)
	}
	if public != "" {
		if alg != "" || out != "" {
			return exit(ExitError, "%s", keygenUsage)
		}
		k, err := sig.ReadPrivateKeyFile(public)
		if err != nil {
			return exit(ExitError, "--public: %v", err)
		}
		a.printf("%s\n", sig.FormatPublicKey(k.Public()))
		return nil
	}
	if alg == "" || out == "" {
		return exit(ExitError, "%s", keygenUsage)
	}
	algorithm, err := sig.ParseAlgorithm(alg)
	if err != nil {
		return exit(ExitError, "--alg: %v; writ makes keys of %s", err, algorithmNames())
	}
	if st := algorithm.Status(); st != sig.Current {
		return exit(ExitError, "--alg: %s is %s: writ no longer makes keys of it; writ makes keys of %s", algorithm, st, algorithmNames())
	}
	pubFile := out + ".pub"
	for _, f := range []string{out, pubFile} {
		if _, err := os.Lstat(f); err == nil {
			return exit(ExitError, "%s exists; writ keygen never replaces a file", f)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return exit(ExitError, "%v", err)
		}
	}
	k, err := sig.GenerateKey(algorithm)
	if err != nil {
		return exit(ExitError, "%v", err)
	}
	if err := sig.WritePrivateKeyFile(out, k); err != nil {
		return exit(ExitError, "%v", err)
	}
	pub := k.Public()
	if err := sig.WritePublicKeyFile(pubFile, pub); err != nil {
		return exit(ExitError, "%v (the private key is written to %s)", err, out)
	}
	a.printf("private key: %s\npublic key:  %s\nfingerprint: %s\n", out, pubFile, pub.Fingerprint())
	a.printf("signer-list line (replace <principal>):\n<principal> %s\n", signers.KeyText(pub))
	return nil
}

func algorithmNames() string {
	var names []string
	for _, alg := range sig.Algorithms() {
		if alg.Status() == sig.Current {
			names = append(names, string(alg))
		}
	}
	return strings.Join(names, ", ")
}
