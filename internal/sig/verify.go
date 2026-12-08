package sig

import (
	"crypto/mldsa"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// ErrBadSignature is the error a signature that does not verify gives.
var ErrBadSignature = errors.New("signature does not verify")

// maxNamespace is FIPS 204's and FIPS 205's limit on a context string.
const maxNamespace = 255

func checkNamespace(namespace string) error {
	if namespace == "" {
		return errors.New("signature namespace is empty")
	}
	if len(namespace) > maxNamespace {
		return fmt.Errorf("signature namespace is %d bytes; the most is %d", len(namespace), maxNamespace)
	}
	return nil
}

// Verify checks that signature is pub's signature of message under namespace.
// A signature that does not verify gives an error wrapping [ErrBadSignature].
//
// Verify does not consult the algorithm's status: a retired-only algorithm's
// signatures still verify, and whether one counts is the signer list's
// question.
func Verify(pub PublicKey, namespace string, message, signature []byte) error {
	if pub.isZero() {
		return errors.New("verify: no public key")
	}
	if err := checkNamespace(namespace); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	return verify(pub, namespace, message, signature)
}

// verify is Verify with an empty namespace allowed, so the NIST vectors, some
// of which have an empty context, exercise the same code.
func verify(pub PublicKey, context string, message, signature []byte) error {
	if len(context) > maxNamespace {
		return fmt.Errorf("verify: context is %d bytes; the most is %d", len(context), maxNamespace)
	}
	if want := pub.alg.SignatureSize(); len(signature) != want {
		return fmt.Errorf("verify: %w: a %s signature is %d bytes, not %d",
			ErrBadSignature, pub.alg, want, len(signature))
	}
	switch pub.alg {
	case MLDSA65:
		if err := mldsa.Verify(pub.mldsa, message, signature, &mldsa.Options{Context: context}); err != nil {
			return fmt.Errorf("verify: %w: %s: %w", ErrBadSignature, pub.alg, err)
		}
	case SLHDSASHA2128s:
		if !slhdsa.Verify(pub.slhdsa, slhdsa.NewMessage(message), signature, []byte(context)) {
			return fmt.Errorf("verify: %w: %s", ErrBadSignature, pub.alg)
		}
	default:
		panic("sig: no implementation for " + string(pub.alg))
	}
	return nil
}
