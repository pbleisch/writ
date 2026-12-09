# Cryptography inventory

Every use of cryptography in writ 0.2, the standard behind it, and the code
that does it: a small cryptographic bill of materials. writ signs and hashes.
It does not encrypt.

## Uses

| Use | Algorithm | Standard | Key or format | Library |
|---|---|---|---|---|
| Writer signatures: acts, pins, ledger records and a signer's own set-asides | ML-DSA-65, hedged (randomized) | FIPS 204 | Private key: PKCS#8 PEM, RFC 9881 seed-only form. Public key: X.509 SubjectPublicKeyInfo (SPKI), RFC 9881 | Go 1.27 standard library, `crypto/mldsa` and `crypto/x509` |
| Recovery signatures: recovery set-asides | SLH-DSA-SHA2-128s, randomized | FIPS 205 | Private key: PKCS#8 PEM, RFC 9909. Public key: SPKI, RFC 9909 | `github.com/cloudflare/circl` `sign/slhdsa`; PKCS#8 and SPKI encoded by writ with Go's `encoding/asn1` |
| Domain separation | The FIPS 204 and FIPS 205 context string | FIPS 204, FIPS 205 | `writ-act@v1` for acts, pins, ledger records and own set-asides; `writ-recover@v1` for recovery set-asides | as above |
| Key fingerprint | SHA-256 over the key's SPKI DER | FIPS 180-4 | `sha256:<64 hex>`, in every record's signature envelope and in `writ keygen`'s output | Go `crypto/sha256` |
| Record ids and paths; binding hashes; a set-aside's target; a tool act's report digest | SHA-256 | FIPS 180-4 | `sha256:<64 hex>`; a record's path is its id | Go `crypto/sha256` |
| A retired key's record set | SHA-256 content addresses: the records' paths | FIPS 180-4 | A text file beside the signer list | none: it is a list of paths |
| A gate's file witness | git object ids: SHA-1, or SHA-256 in a SHA-256 repository | | `<blob> <path>` lines | git |
| Transport to the forge | SSH, git's, outside writ | | The writer's deploy key (`init --push-key`); classical, with the key exchange the client and forge agree on | OpenSSH, run by git |
| Indirect only | `golang.org/x/crypto` (`cryptobyte`, `sha3`, `blake2b`) and `golang.org/x/sys/cpu`, which circl imports | | | as `go.mod` records them |

Every record carries one signature, in writ's envelope:

```json
"sig": {
  "alg": "ml-dsa-65",
  "key": "sha256:<64 hex: the signing key's fingerprint>",
  "value": "<standard base64 of the signature>"
}
```

The signature is over the record's canonical bytes (its fields as JSON, keys
sorted, no whitespace, RFC 8785 string escaping), with the record's namespace
as the context string, so a signature made under one namespace never verifies
under the other. The envelope names the key, and the signer list holds it: a
reader checks a signature only against a key the list names for the record's
principal.

## Algorithm status

writ's code holds a table of the algorithms it knows. A status says what writ
still trusts an algorithm for:

- `current`: its keys sign and verify.
- `retired-only`: its signatures count only for a retired key's record set.
  writ refuses to sign with it or make keys of it, and refuses a signer list
  that holds an unretired key of it (exit 2).

A status changes only in a writ release. README "Changing signature type" is
the runbook for moving a ledger off an algorithm. This table is the code's, and
a test in `internal/sig` fails when the two disagree:

| Algorithm | Status | OID | Public key | Signature |
|---|---|---|---|---|
| ml-dsa-65 | current | 2.16.840.1.101.3.4.3.18 | 1952 bytes | 3309 bytes |
| slh-dsa-sha2-128s | current | 2.16.840.1.101.3.4.3.20 | 32 bytes | 7856 bytes |

Each algorithm is checked against NIST's ACVP known-answer vectors
(`internal/sig/testdata/acvp`), and its key files and signatures against
OpenSSL's, both from files kept in the repository and live with OpenSSL 3.5 or
later.

## What writ does not do

- No encryption and no key exchange. The only secrets are private signing
  keys, kept in files of mode 0600 that writ refuses to read when others can,
  and never encrypted (see README "Keys").
- No stateful hash-based signatures (LMS, XMSS). A writer cannot be trusted to
  keep a signature counter that must never repeat.
- No signatures over git commits. Signatures are on records, so they survive
  any rebase, re-application or shallow fetch.

## Build requirements

- Go 1.27 or later: `crypto/mldsa` is new in it.
- Do not build writ with `GOFIPS140=v1.0.0`. Go's v1.0.0 FIPS 140-3 module
  has no ML-DSA: the build succeeds, but writ cannot sign or verify with a
  writer's key, and `internal/sig`'s tests fail.

## Reading it from a binary

`go version -m <path to writ>` prints the Go version a writ binary was built
with and every module version in it, including circl's.
