package sig

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// Signer holds a private key, wherever it lives: in writ's memory, or behind
// an external signer. It only makes signatures; writ signs through [Sign],
// which checks them.
type Signer interface {
	// Public is the key the signer signs with.
	Public() PublicKey
	// Sign signs message under namespace.
	Sign(namespace string, message []byte) ([]byte, error)
}

// Sign asks s for its signature of message under namespace. It refuses a key
// whose algorithm is not current, and it verifies the signature before
// returning it, so a faulty signer cannot put a signature that does not
// verify on a record.
func Sign(s Signer, namespace string, message []byte) ([]byte, error) {
	pub := s.Public()
	if pub.isZero() {
		return nil, errors.New("sign: the signer has no public key")
	}
	if st := pub.alg.Status(); st != Current {
		return nil, fmt.Errorf("sign: %s is %s: its keys can no longer sign", pub.alg, st)
	}
	if err := checkNamespace(namespace); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	signature, err := s.Sign(namespace, message)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if err := Verify(pub, namespace, message, signature); err != nil {
		return nil, fmt.Errorf("sign: the signer's signature does not verify: %w", err)
	}
	return signature, nil
}

// PrivateKey is a private key held in writ's memory. It is a [Signer], and it
// signs hedged: FIPS 204's and FIPS 205's randomized signing.
type PrivateKey struct {
	pub    PublicKey
	mldsa  *mldsa.PrivateKey
	slhdsa *slhdsa.PrivateKey

	// deterministic makes signatures deterministic, for known-answer tests.
	deterministic bool
}

// NewPrivateKey makes a PrivateKey from a library key: a *mldsa.PrivateKey of
// ML-DSA-65, or an SLH-DSA-SHA2-128s slhdsa.PrivateKey or *slhdsa.PrivateKey.
func NewPrivateKey(key crypto.PrivateKey) (*PrivateKey, error) {
	switch k := key.(type) {
	case *mldsa.PrivateKey:
		pub, err := NewPublicKey(k.PublicKey())
		if err != nil {
			return nil, err
		}
		return &PrivateKey{pub: pub, mldsa: k}, nil
	case slhdsa.PrivateKey:
		return NewPrivateKey(&k)
	case *slhdsa.PrivateKey:
		pub, err := NewPublicKey(k.PublicKey())
		if err != nil {
			return nil, err
		}
		return &PrivateKey{pub: pub, slhdsa: k}, nil
	}
	return nil, fmt.Errorf("private key: %T is not a key writ knows", key)
}

// Public is the key's public half.
func (k *PrivateKey) Public() PublicKey { return k.pub }

// Sign signs message under namespace, without the checks [Sign] makes.
func (k *PrivateKey) Sign(namespace string, message []byte) ([]byte, error) {
	switch k.pub.alg {
	case MLDSA65:
		opts := &mldsa.Options{Context: namespace}
		if k.deterministic {
			return k.mldsa.SignDeterministic(message, opts)
		}
		return k.mldsa.Sign(rand.Reader, message, opts)
	case SLHDSASHA2128s:
		msg := slhdsa.NewMessage(message)
		if k.deterministic {
			return slhdsa.SignDeterministic(k.slhdsa, msg, []byte(namespace))
		}
		return slhdsa.SignRandomized(k.slhdsa, rand.Reader, msg, []byte(namespace))
	case "":
		return nil, errors.New("sign: no private key")
	}
	panic("sig: no implementation for " + string(k.pub.alg))
}
