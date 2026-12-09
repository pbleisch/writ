# Design note

writ does one job: record a person's acts of authority on a corpus, and say
what has standing. It does not validate the corpus, schedule checks, repair
anything or land changes. Those belong to the corpus's own checker (for a
[corpus](https://github.com/pbleisch/corpus) tree, `corpus check`) and to
whatever gate merges work.

writ keeps everything about authority: acts, signatures, the `writ` branch,
the fold into standing, and `check`, `verify`, `status` and `why`. Everything
about what an entry is, and which of its bytes bind, belongs to a binder.

## The problem

A person approves a plan, or ratifies a rule, and agents then do work under
that approval. Three things go wrong when the approval is only written into
the plan itself, as a field or a line of text:

- The plan can be edited after the approval and still carry it. Nothing ties
  the approval to the words that were approved.
- Anyone who can edit the plan can write the approval. An agent asked to get
  its plan approved can mark it approved.
- A gate that asks "is this approved?" reads the same file the agent edits,
  so the answer is only as good as the least careful writer.

writ answers each in turn. An approval is keyed to a hash of exactly the parts
of the entry that bind, so an edit to those parts ends the match and an edit to
the rest does not. Approvals are written only from writer clones, signed with
keys the readers' signer list names (and, where a gate has signer rules, only
on the kinds those rules give each key), and kept outside the entries, so
editing an entry can never grant it. And readers derive standing from the signed record at a
commit, never from a working tree or a stored status.

## Why it is built this way

- **Acts live in the corpus's own repository, on an orphan branch.** A clone
  or a fetch brings them; nothing extra is hosted or configured; a reader at
  any commit of the corpus can answer from the same repository. The branch
  shares no history with the corpus, so it never merges into it.
- **One file per act, named by its own hash.** Two writers' acts never touch
  the same file, so a lost push is repaired by re-applying, never by merging
  content, and a file names exactly the bytes it holds.
- **Signatures are on records, not commits.** A record's signature survives
  any rebase, re-application or shallow fetch, so CI can verify from a depth 1
  fetch, and the writer can re-create its commits on a moved tip without
  re-signing anything.
- **Every record names its ledger.** A signature on a record says which key
  signed it, not where it was meant to count, so a record copied onto another
  ledger whose signer list holds the same key would count there too. Each
  ledger has a random id in its signed ledger record, and every act, pin and
  set-aside signs that id; a copy names another ledger's id and counts for
  nothing. See "The ledger record".
- **Standing is a fold over acts, never stored.** A stored status is a cache
  that can disagree with its source. Folding grants and retires against the
  hash the content produces now means a revert restores standing without a
  new act, and an edit ends it without anyone writing anything.
- **The person's exact words and where they said them are part of every act.**
  A signature proves which key wrote an act, not that the person decided it.
  The words and source let anyone check the act against the record of what
  the person actually said (`verify --sources`).
- **A signer vouches only for what it owns.** An act is a signed claim by a
  named key about exact content, so a tool can vouch for what it checked as a
  person's agent vouches for what the person decided. Per-kind signer rules,
  kept by the gate, say whose claims count on which kinds; see "Several
  vouchers".
- **The binder is pinned and versioned.** What binds is the corpus's business,
  not writ's, but a reader must compute the hash exactly as the writer did. A
  pin on the ledger names the binder and its version; a reader refuses any
  other, and a grant counts only against a hash from the binder that made it.

## The binder contract

A binder answers one question: for this entry id at this commit, what is its
binding hash, why can it not be bound, or does no such entry exist. writ asks
nothing else of a corpus.

A binder is named `name@version`, where the version is the version of its
rules: a change that could change any hash is a new version. writ has one
built in, `corpus@1` (below), and runs any other as an executable named
`writ-binder-<name>` on `PATH`. A built-in is never looked up on `PATH`, so no
executable can stand in for `corpus`.

### Finding a binder, and what writ checks

To open the binder a pin names, writ first looks for a built-in of that name.
Only when there is none does it look up `writ-binder-<name>` on the `PATH` of
the process running writ, taking the first match as Go's `exec.LookPath` finds
it (a match through a relative `PATH` entry, such as `.`, is refused). There is
no other search path, configuration or registry.

writ then runs `describe` and refuses the binder unless it answers with exactly
the pin's name and version. That is the whole check. writ does not record or
compare the executable's path, its bytes, a hash or a signature, so the pin
names a binder's rules, not a particular program. Any executable that is found
first on `PATH` under that name and answers `describe` with that name and
version is the binder, and its `list` and `bind` answers are what an entry's
bytes are, as far as writ knows. The contract checks (ids, hash syntax, no
partial answers) catch a malformed answer, not a wrong one.

The binder runs as the user running writ, with that process's environment
(less the git variables above) and no sandbox beyond the empty working
directory and the timeout.

So whoever can change the `PATH`, or write into any directory on it ahead of
the real binder, on a writer's or reader's machine controls what binds there;
see "Trust". The built-in `corpus@1` is not exposed this way.

### The protocol

```text
writ-binder-<name> describe
  {"binder":"<name>","version":N}

writ-binder-<name> list <git-dir> <commit>
  one JSON object per line, for every entry:
  {"id":"<kind>:<slug>","path":"<where it lives>","hash":"sha256:<64 hex>"}
  {"id":"<kind>:<slug>","path":"<where it lives>","unbindable":"<why>"}
  and for anything skipped that is not an entry:
  {"problem":"<what>","detail":"<why>"}

writ-binder-<name> bind <git-dir> <commit> <id>
  one line, the entry as list prints it; exit 3 when there is no such entry
```

Exit 0 is an answer. Any other exit (3 from `bind` aside) is an error, and
stderr says why. writ passes a git directory and a full commit id, and runs the
binder in an empty directory with no `GIT_DIR`, `GIT_WORK_TREE` or
`GIT_INDEX_FILE` in its environment. Ten minutes without an answer is an error.

A binder must:

- read the commit's objects (`git ls-tree`, `git cat-file`), never a working
  tree;
- be deterministic: the same question prints the same bytes;
- emit ids that pass writ's id syntax (below), each at most once, and hashes
  of the form `sha256:<64 lowercase hex>`. writ refuses a whole answer that
  breaks the contract rather than use part of it;
- refuse, with `unbindable`, an entry whose hash would cover nothing: a hash
  over nothing would survive every edit.

`writ binder test [--binder <name>@<version>] [--at <commit>] [--vectors <dir>]`
checks a binder (by default the one the ledger pins): it describes itself as
named; `list` follows the protocol; two runs print the same bytes; a checkout
of the commit with every file changed lists the same (a clone sharing the
repository's objects, run from inside the changed checkout); `bind` agrees with
`list` for every entry and exits 3 for one it does not hold; and each golden
vector passes. A vector is a directory holding `tree/` (the files of a commit)
and `list.jsonl` (what `list` must print for it, in any order).

### Ids

writ owns the id syntax and nothing beyond it. An id is `kind:slug`; writ
derives the kind from it to group entries in `status`, `why` and JSON, and
looks up a bare slug over the binder's list when exactly one kind answers to it.

```text
id      = kind ":" slug
kind    = 1*kchar        ; no ":" "/" "\", whitespace or control characters
slug    = segment *( "/" segment )
segment = 1*schar        ; no "/" "\", whitespace or control characters,
                         ; never "." or ".."
```

The whole id is valid UTF-8 and at most 1024 bytes. A slug may contain `:`.
Against writ's first id rules this tightens (UTF-8, the length limit, no
empty, `.` or `..` segment) and loosens one thing: `/` was refused anywhere,
and is now allowed between non-empty slug segments, so a slug can name a path
(`file:docs/plans/search.md`) but never climb out of one or start at a root.

### The pin

The ledger branch names its binder in a pin, `pins/<id>.json`, signed by the
writer like an act:

```json
{
  "pin": {
    "at": "2026-12-07T14:00:00Z",
    "binder": "corpus@1",
    "ledger": "<64 hex: the ledger's id>",
    "recorded_by": "trusted-agent",
    "v": 3
  },
  "sig": {
    "alg": "ml-dsa-65",
    "key": "sha256:<64 hex: the signing key's fingerprint>",
    "value": "<base64 signature>"
  }
}
```

`writ init --binder <name>@<version>` writes it: `corpus@1` on a new ledger by
default, and a new pin when adopting a ledger with `--binder` naming another
binder. init refuses a binder it cannot open itself. The latest pin (by `at`,
then id) is in force; pins, like acts, are only ever added. A pin is signed
under the acts' namespace, `writ-act@v1`, so a signer list that admits the
writer's acts admits its pins; neither can stand in for the other, because a
signature covers one record's canonical bytes and their keys differ. A pin
names its ledger as an act does, so a pin copied from another ledger pins
nothing (see "The ledger record"). A ledger with no pin, made before pins
existed, reads as pinned to `corpus@1`.

Every reader opens the pinned binder and asks it to describe itself, and
refuses (exit 2, no result) when it is missing or answers to another name or
version. A task agent cannot change the pin: the branch's push allowlist stops
it, and `verify` refuses a pin signed by a key the signer list does not name.

Each grant records the binder that computed its hash, and a grant counts only
against a hash from the same binder. After a new pin, every entry granted
under the old one reads as edited since its grant, never silently passing or
voided, until it is granted again.

### corpus@1

The built-in binder: the `norm:1` binding hash over a
[corpus](https://github.com/pbleisch/corpus) tree. The model and the hash were
first written in [kept](https://github.com/pbleisch/kept) and are now specified by
corpus; `corpus hash` computes the same bytes. It is
also served over the protocol, as `writ binder corpus describe`,
`writ binder corpus list [--root <dir>] <git-dir> <commit>` and
`writ binder corpus bind [--root <dir>] <git-dir> <commit> <id>`, so it is the
reference implementation and an external binder can wrap it. Its one option is
the corpus root: `--root` on readers, the writer clone's configured root, or
else `docs/` when `docs/_schema` exists, else the repository root when
`_schema` does.

It reads only this from the commit:

- **From each schema**, `<root>/_schema/<type>.yaml`: `type`, the `hash` list,
  and `body` (a prose field name, or a list of H2 section identifiers). Fields,
  links, id shapes, descriptions and icons are not its business.
- **From each entry**, `<root>/<type>/**/*.md`: the frontmatter's `id` (the
  entry is `<type>:<id>`; the directory decides the type), its `fields:` block,
  the authored `links` a `links.<relation>` hash name refers to, and the H2
  sections a `body.<section>` hash name refers to. A file that is not an entry
  (no frontmatter, no id) is a problem line, not an entry; so is an entry whose
  id writ's syntax refuses. Two files claiming one id stop the read. `_links`
  manifests are never read: a link a third party asserts must never bind.
- **The binding hash** is kept's `norm:1` preimage exactly: the domain
  `kept/binding-hash\nnorm:1\n`, the hash list sorted and read as a set, each
  name followed by an absent or present mark and its tagged, length-prefixed
  value, every text normalized (byte-order mark, NFC, line endings, trailing
  spaces and tabs, one final newline). The domain string keeps kept's name on
  purpose: changing it would be `norm:2`, and `corpus@2`.
- **Scalar types are part of the hash**, because the encoder tags text,
  integers, unsigned integers, floats, booleans and null differently, and the
  type comes from the YAML decoder. writ uses kept's decoder at kept's version
  (`github.com/goccy/go-yaml v1.19.2`) and kept's `golang.org/x/text v0.44.0`
  for NFC. `internal/corpus/typing_test.go` and the golden scalar vectors fail
  if an upgrade changes either.
- **Unbindable**: an entry whose schema says `hash: []`, or whose kind has no
  schema, cannot be granted.

The code is lifted from kept at `29d819c`: `internal/canonical` (normalize,
encode, hash), the `hash` and `body` parts of `internal/schema` with the frozen
section identifier rule, and the frontmatter, section and authored-link readers
of `internal/corpus`. `TestWritAgreesWithKept` holds writ to kept's computed
output over kept's own fixture, a vector corpus written for writ, the lab
corpus, and kept's real corpus, where writ reproduces all 116 hashes kept's own
ledger recorded when it ratified those entries. `TestTheCorpusBinderReproducesKept`
holds `corpus@1` to the same outputs through the binder seam, reading each
corpus from a git commit.

### files@1, the worked example

`cmd/writ-binder-files` builds `writ-binder-files`, a small external binder
written against git and the Go standard library alone. Every regular file in
the commit is an entry, `file:<path>`, and its hash is the SHA-256 of its bytes
after a light normalization: a file with a NUL byte is binary and hashed as it
is; any other loses a leading UTF-8 byte-order mark, and its CRLF and lone CR
line endings become LF. For an LF file without a BOM the hash is exactly
`sha256sum` of the file. A path writ's syntax refuses, a symbolic link and a
submodule are problem lines. Its golden vectors are in
`cmd/writ-binder-files/testdata/vectors`:

```sh
go build -o ~/bin/writ-binder-files ./cmd/writ-binder-files
writ init ... --binder files@1
writ -C $L approve file:docs/plans/search.md --words "..." --source ...
writ binder test --vectors cmd/writ-binder-files/testdata/vectors
```

## The act

One act per file, `acts/<year>/<id>.json`, on the orphan branch `writ`:

```json
{
  "act": {
    "at": "2026-12-06T00:35:52Z",
    "at_commit": "<the commit the hash was computed at>",
    "binder": "corpus@1",
    "by": "Alex",
    "entry": "deliverable:feeder-step-one",
    "hash": "sha256:<64 hex>",
    "kind": "grant",
    "ledger": "<64 hex: the ledger's id>",
    "recorded_by": "trusted-agent",
    "source": "chat:2026-12-07-step-one-approval",
    "v": 4,
    "verb": "approve",
    "words": "yes, approve step 1 as written"
  },
  "sig": {
    "alg": "ml-dsa-65",
    "key": "sha256:<64 hex: the signing key's fingerprint>",
    "value": "<base64 signature>"
  }
}
```

- `kind` is `grant` or `retire`; `verb` is writ's word the person used:
  `approve` or `ratify` for a grant, `release` for a retire. A binder never
  supplies or renames a verb.
- A grant records the `hash` and the `binder` that computed it. A retire
  carries neither: it ends standing whatever the content says.
- A reader names an entry's state in the words of the verb its grant was made
  with: approved and edited since approval, or ratified and edited since
  ratification. An entry no act names reads not granted.
- `ledger` is the id of the ledger the act was recorded on, from its ledger
  record. An act naming another counts for nothing here (see "The ledger
  record").
- The act is version 4, the version writ writes. Version 3, which writ 0.2.0
  wrote, names no ledger: it is read, and counts only where the ledger record
  seals it. Versions 1 and 2, signed by writ 0.1 with SSH signatures, are
  problems (exit 4), named as writ 0.1's.
- The signed bytes are the act in canonical JSON: keys sorted, no whitespace,
  RFC 8785 string escaping. The signature is over those bytes, under the
  namespace `writ-act@v1` (see "Signing"), so it survives any merge, reorder
  or shallow fetch.
- The id is the SHA-256 of the same bytes, so a file names its own content.
- The file's rendering is fixed. A reader refuses any file that is not exactly
  what writ would write for its act and signature, at exactly its own path.
- `by` is the person; `recorded_by` is the principal that signed, and the name
  its key must be listed under. Every act a person makes carries `words` and
  `source`. A tool's act carries `tool`, `result`, `report` and `source` in
  their place (see "Several vouchers").

## The ledger record

A signature proves which key signed a record, and nothing in an act of writ
0.2.0 said which ledger it was signed for. Two ledgers whose signer lists hold
one key, as when one trusted agent records for several repositories, would
each count the other's acts: an approval copied from one onto the other's
branch granted there, a release ended grants there, and a pin changed its
binder. The copy only adds a file, so the history checks pass it.

Each ledger has a ledger record at the fixed path `ledger.json`, signed under
the acts' namespace by the person's writer that made the ledger:

```json
{
  "ledger": {
    "at": "2026-12-07T14:00:00Z",
    "id": "<64 hex: 32 random bytes>",
    "recorded_by": "trusted-agent",
    "sealed": [],
    "v": 1
  },
  "sig": {"alg": "ml-dsa-65", "key": "sha256:<64 hex>", "value": "..."}
}
```

- `id` is drawn at random when the record is made, so no two ledgers share
  one, whatever repository, fork or signer list they have. Every act, pin and
  set-aside names it in `ledger`, inside the bytes it signs.
- The path is fixed, so a branch holds one ledger record. Another, a second
  writer's or one copied in, could only replace it: a writer's sync refuses a
  forge commit that changes it, `verify` refuses a history that does, and a
  gate's witness refuses a tip that holds other bytes there.
- A reader counts it as it counts a pin: it decides which ledger every other
  record belongs to, as a pin decides how every entry is hashed. Its key must
  be on the signer list for its `recorded_by`, and under rules that principal
  must be one who may pin. The recovery key never sets the counted ledger
  record aside.
- `sealed` lists records writ 0.2.0 made, as below; a ledger made with its
  record seals nothing.

Every reader, at any depth, sorts each act, pin and set-aside by it. A record
whose `ledger` is this ledger's id is read as before. One naming another id is
from another ledger, whoever signed it: `status`, `check` and `why` leave it
out, list it under "from another ledger" and count it for nothing, so a gate
keeps answering from the ledger's own records; `verify` reports it as a
problem. A forgery stays a problem whichever ledger it names. A ledger with no
ledger record, or one whose record the reader does not count, fails
verification for every reader (exit 4): no record on it could be told from a
copy.

### Sealing a ledger writ 0.2.0 made

writ 0.2.0's records (act version 3, pin version 2, set-aside version 2) name
no ledger. A person's writer seals such a ledger by running `writ init` again:
it writes the ledger record with `sealed` listing the path of every record on
the tip, sorted, and pushes it. A record of those versions counts only where
the ledger record seals it, so the records the ledger held keep counting there
and on no other ledger, and one copied in after the seal counts nowhere. A
sealed path the tip lacks is a problem, as a record a retired key's set names
is.

The seal trusts the tip it lists, as seeding a witness does. To keep out an
act copied in before it, init refuses to seal an act whose `at_commit` is
neither in its clone nor fetchable from the forge by id: it was recorded
against another repository. init names each such act; it counts for nothing,
and `verify` reports it until the recovery key sets it aside. A copy from a
ledger of a fork, which shares the corpus's commits, passes that test; the
README tells the person to read the entries before sealing when one may have
been copied in. If two writers seal at once, the one whose push loses drops
its own record and takes the other's.

writ 0.2.0 gives no result (exit 4) on a sealed ledger, because it reads no
`ledger.json`, and this writ gives none on an unsealed one, so a gate is never
passed by a version that cannot tell a copy.

### Why the id is in the record

Other ways to tell a copy were weighed and left:

- **Checking `at_commit`** at every read, that it is a commit of the corpus or
  an ancestor of its branch. A depth 1 gate holds neither the corpus history
  nor the commits a pull request's acts name, and two ledgers of forks share
  commits. It is used once, when sealing, where the writer holds the history.
- **A namespace per ledger**, the id in the signature's context string rather
  than in the record. It binds as well, but a recovery key's signer-list line
  would have to name every ledger's namespace, and a record would no longer
  say which ledger it belongs to: a copy would read as a bad signature, a
  problem at every gate, never as a record from another ledger.
- **A principal per ledger** on the signer lists. That is configuration every
  operator must get right, and it fails open: one key listed for two ledgers
  under one name brings the copy back.

## Signing

writ signs every record itself, in process, and verifies each signature
before it commits anything. Nothing outside the binary signs: no
`ssh-keygen`, no agent socket.

### The envelope

Every act, pin, set-aside and ledger record carries one signature, in writ's
envelope:

```json
"sig": {"alg": "ml-dsa-65", "key": "sha256:<64 hex>", "value": "<base64>"}
```

- `alg` is the signing key's algorithm, by writ's name for it.
- `key` is the key's fingerprint: SHA-256 over its X.509
  SubjectPublicKeyInfo (SPKI) DER.
- `value` is the signature, in standard padded base64, of exactly the
  algorithm's signature size.

The envelope names the key rather than carrying it. The signer list holds the
keys, so a reader checks a signature only against a key the list names for
the record's principal, and an ML-DSA-65 key would add 2.6 KB of base64 to
every record. A reader without a signer list checks a record's form and id,
not its signature.

An envelope with a key missing or one writ does not know, an algorithm writ
does not know, or a value of the wrong size is a problem (exit 4). So is a
`sig` that is a string, as writ 0.1 wrote it, which the reader names as writ
0.1's.

### Namespaces

A signature is made under a namespace, which is the FIPS 204 or FIPS 205
context string: `writ-act@v1` for acts, pins, ledger records and own
set-asides, and
`writ-recover@v1` for recovery set-asides. A signature made under one never
verifies under the other, so no act can stand for a recovery record. The
signer list's `namespaces="..."` option limits which a key may sign under.

### Algorithms and their status

writ's code holds a table of the algorithms it knows, with each one's OID,
key and signature sizes, and status:

| Algorithm | Standard | Used for | Status |
|---|---|---|---|
| `ml-dsa-65` | FIPS 204 | writers' keys | current |
| `slh-dsa-sha2-128s` | FIPS 205 | recovery keys | current |

- `current`: its keys sign and verify.
- `retired-only`: its signatures count only for a retired key's record set.
  writ refuses to sign with it, to make keys of it, and to read a signer list
  that holds an unretired key of it (exit 2).

A status is changed by a writ release, not by a gate's configuration: the
release is reviewed once, and every gate that takes it agrees. Verification
never consults the status, so a retired-only algorithm's retired keys keep
their records counting.

Writers' keys are ML-DSA-65, a lattice scheme that is fast and small enough to
sign every act. Recovery keys are SLH-DSA-SHA2-128s, a hash-based scheme whose
signatures are larger and slower, which rests only on the hash function: the
key that has the most power and signs least takes the most conservative
assumption. [cryptography.md](cryptography.md) lists every use of
cryptography in writ and keeps this table in step with the code.

### Keys

A private key file is unencrypted PKCS#8 in PEM, mode 0600: ML-DSA-65 in RFC
9881's seed-only form, SLH-DSA-SHA2-128s as RFC 9909 gives it. These are the
files OpenSSL 3.5 and later write (for ML-DSA, with
`-provparam ml-dsa.output_formats=seed-only`). A public key file, `<key>.pub`,
is one line, the algorithm and the base64 of the key's SPKI DER, which is the
key text a signer list takes. `writ keygen --alg <alg> --out <file>` writes
both, and is the person's or the operator's command, never an agent's.

### One signature per record

A record carries one signature, by one key of one algorithm. Moving off an
algorithm does not need two: it is a key retirement, which freezes the old
key's records by their content-addressed paths, so they keep counting even
after the old algorithm is broken, and nothing it signs later counts. That
rests only on SHA-256, not on the algorithm being left.

### Changing algorithm

To move a ledger from algorithm A to B: every reader is upgraded to a writ
that knows B; each principal gets a B key; each A key is retired with `writ
retire-key` and its B key listed; each writer is re-made on B; and, if A is to
go entirely, a writ release marks A retired-only, which gates take only after
every A key on their list is retired. The README's "Changing signature type"
gives the steps with their commands.

### The signer seam

Signing goes through one interface in `internal/sig`: a signer gives its
public key and signs a message under a namespace, and writ verifies what it
returns before using it. The file signer, a key file read into writ's memory,
is the only signer today. An external signer protocol, `writ-signer-<name>`
answering `describe` and `sign <namespace>` as a binder answers its protocol,
is the seam for keys held in hardware, the Apple Secure Enclave first. It is
not in this version.

## The fold

Kept's register (kept decision 0032), unchanged: acts are ordered by `at`, then
id, never by file or commit order. A grant adds its hash to the entry's set, a
retire empties the set, and an entry has standing when the set holds the hash
its content produces now. A hash in the set counts only together with the
binder that computed it. Reverting an edit restores standing without a new act.
A granted entry the binder no longer holds keeps standing and is shown absent.
The writer stamps each act strictly after every act already on the ledger, so
one writer's acts fold in the order it recorded them. It refuses to stamp more
than a day past its own clock, naming the act that dates the ledger that far
ahead: one act dated far in the future, whether by a wrong clock or planted,
would otherwise carry every later act with it, and past 9999-12-31T23:59:59Z
out of the format. A reader folds only the acts it counts (see "Several
vouchers"), never an act set aside (see "Setting aside") and never an act from
another ledger (see "The ledger record"); neither of those dates anything
either.

## Trust

The threat model is an untrusted agent sharing the writer's machine: it can
read and write the corpus, push branches to the forge with its own credential,
and run any program, but it is not the person and must not be able to record
an act in their name.

The readers' signer list, with its signer rules when it has them, is the root
of trust; CI is a convenience. Signatures prove which key wrote an act or a
pin, and the ledger id each names proves which ledger it was written for, so a
record copied from another ledger that trusts the same key counts for nothing
(see "The ledger record"). The forge's protected branch (an allowlist of the writers' deploy keys,
no force push) is what stops other credentials writing. Readers check that
every commit only adds files, and with `--since` that a tip verified before is
still contained: a value the ledger has held is never unreachable (kept
decision 0054), kept by the reader rather than by a git setting. writ refuses
to record outside the writer clone, which is a guard rail; the branch
protection is the fence.

A pinned external binder is trusted by name and version only (see "Finding
a binder, and what writ checks"). A reader's verdict is only as good as the
`writ-binder-<name>` its `PATH` finds first: a substitute that answers
`describe` correctly can report any hash, so an entry edited after its grant
could read as unchanged. The pin, the signer list and the branch protection do
not stop this, because the binder is chosen on the reader's machine, not on
the ledger. An agent that can change the writer's `PATH` or write to a
directory on it can likewise make the writer's acts cover the wrong bytes. For
a gate:

- prefer the built-in `corpus@1`, which is never looked up on `PATH`;
- otherwise run writ with a fixed `PATH` set by the gate's own configuration,
  not inherited from the job or the repository under check;
- install `writ-binder-<name>` in a directory only the gate's owner can write,
  ahead of any directory others can, and build it from a source and version
  the owner chose;
- run `writ binder test` against it with the binder's golden vectors when it
  is installed or upgraded.

A recovery key, kept off the writer's machine, is the one key that can set
aside a file the owner's key did not make or cannot vouch for; see "Setting
aside". A key that leaked or was rotated out is retired on the signer list,
which keeps its past records counting and nothing it signs after; see
"Retiring a key".

### A gate's file witness

`check` and `status` read the files at the ledger's tip, and `verify` reads its
history only as far as the clone has it. So a tip forced back past a release,
or a branch rewritten without one, brings back the grant the release ended and
passes. `verify --since` catches it, but needs the old tip in the clone, which
a gate that fetches at depth 1 never has.

A file witness needs only the tip. `--witness <file>` on `check`, `status` and
`verify` names a file holding one `<blob> <path>` line, sorted by path, for
every file of the last tip the gate accepted. A tip that lacks any listed path,
or holds another blob at one, fails verification (exit 4). New files never
trip it: acts are only ever added, so the files a gate accepted stay as long
as the ledger does. Because it checks the set of files, which is what standing
depends on, it also accepts a branch rebuilt from a verified tip's files, which
a commit witness cannot.

Two safeguards keep it from failing open:

- A witness that is missing, unreadable, empty or malformed is an error
  (exit 2), never a fresh start. `verify --seed-witness <file>` is the only way
  to start one: it writes only when the ledger verifies and refuses a file that
  exists, so starting over means removing the old witness first, on purpose.
- `verify --witness <file> --update-witness` rewrites the witness only from a
  tip that verified and held every file it listed, so the new witness holds
  everything the old one did.

The witness is the gate's own state, like its signer list. It is stored where
only the gate writes it, and updated only by a job a pull request cannot
change, such as a run on the protected branch after a merge; a
pull-request-triggered job reads it and never writes it. It does not cover
records added after the gate last updated it (a rewind can still drop those
from the forge until a writer clone's next sync restores them), nor a witness
someone deletes and seeds again from a rewound tip.

Not closed by this version: an agent running as the same operating-system user
as the writer that deliberately reads the writer's key file can still sign.
Running agents as another user or in a sandbox closes that. Keeping the key in
hardware that needs the person's presence would close it too; a classical
security key is no answer once its algorithm is broken, so the post-quantum
answer is an ML-DSA-65 signer in the Apple Secure Enclave, behind the signer
seam (see "Signing"), which is not in this version.

### An algorithm break

A second adversary can forge signatures under a key whose private half it
does not hold: a quantum computer, or a classical advance against an
algorithm. Every listed public key is exposed, on every gate's signer list,
so a break of one algorithm lets the forger sign as every listed key of it,
at any later date.

With that, a forger can make new records that verify: a grant the person
never made, a release that ends every grant on an entry, a tool's clean
result, a pin, a record dated far ahead that stops every writer, and, if the
recovery key's algorithm is broken, a recovery set-aside that puts released
grants back in force or ends genuine ones.

What still holds:

- **The fence.** The forge's push allowlist stops a forger who cannot push.
  It rests on git's SSH authentication, which is classical, so it is a
  separate exposure to watch.
- **No record can change.** `verify` refuses a history that edits or removes
  a file, `sync` refuses such a forge commit, and a record lives at its own
  SHA-256 path. Forgeries must be new files.
- **A retired key counts only for its record set.** Whatever time a forgery
  claims, its path is new, so it is left out at the gate and is a problem for
  `verify`. This rests only on SHA-256, and is what makes moving off a broken
  algorithm safe; it does nothing for keys still current.
- **`verify --sources`** finds a forged person's act whose words are not in
  the capture its source names, if the captures are kept apart.
- **`verify --since`, the writer's reflog and the forge's push log** show
  when each record landed, so bad ones can be set aside afterwards.

Signatures are the only line where the fence is not: when the forge or a
deploy key is compromised or the protection is off, when a copy of the
ledger is read away from the forge (as "Rebuild from the files" does), and
for long-lived evidence of who decided what. Two consequences shape the
design. writ must move a ledger between any two algorithms, repeatedly, and
the move is rehearsed before it is needed ("Changing algorithm"). And the most
conservative assumption goes where a key has the most power and signs least:
the recovery key.

## Several vouchers

An act is a signed claim, by a named key, about exact content. Nothing in that
says the key must speak for a person: a security scanner, a test runner or a
release step can hold a key and vouch for what it checked. A gate then says
whose claims it needs: the merge gate requires the owner's approval of the
plan and the scanner's ratification of a clean scan at the commit. A scan
result edited after ratification reads as edited since ratification; one an
agent writes itself is not signed by the scanner's key.

Four questions decide how that works. Each answer keeps every existing ledger,
signer list and command line reading exactly as before: the new behaviour
starts only where a gate supplies signer rules.

### Where signer rules live: with the gate

Signer rules are a file the gate keeps beside its signer list, passed as
`--rules <file>`. They are not pinned on the ledger.

The gate's signer list is the root of trust, and the rules are part of the
same decision: whose claims this gate counts, and about what. A rule pinned on
the ledger would be signed by a key the rule itself constrains, so a writer
could widen its own remit; a gate would then have to name whose rules it
believes, which is a gate-side file again. Keeping rules with the gate also
lets two gates trust different signers over one ledger: the merge gate counts
the owner and the scanner, a deploy gate the scanner and the test runner.

A writer clone can be given the same file (`writ init --rules`), and then
refuses, before signing, an act its own rules would leave out. That is a guard
rail; the gate's file is what counts.

The rules are per kind, so each key vouches only for what it owns:

```text
# writ signer rules: whose acts count, on which kinds
kind     deliverable   trusted-agent
kind     decision      trusted-agent
kind     scan          scanner
kind     tests         test-runner
default  trusted-agent
tool     scanner test-runner
```

- `kind <kind> <principal>...`: the signers whose acts count on entries of
  that kind.
- `default <principal>...`: the signers for every kind no `kind` line names.
  Without it, a kind no line names has no signer.
- `tool <principal>...`: these signers are tools (below). Every other
  principal the rules name records a person's acts.
- `pin <principal>...`: the signers whose binder pins count. Without it, a
  pin counts from any principal the rules name that is not a tool.

A principal is a name on the signer list; the rules refuse to load if they
name one the list does not. A kind's own line replaces `default` for it, so
`kind scan scanner` with `default trusted-agent` keeps the owner's agent from
ratifying scans and the scanner from approving plans. Lines are a keyword and
whitespace-separated values; `#` starts a comment line; an unknown keyword, a
kind named twice, a second `default` or `pin` line, a tool given no kind and a
tool on the `pin` line are refused.

Verbs are not restricted. A signer that may act on a kind may approve, ratify
or release it.

### Acts outside a gate's trust: left out, never counted

Without `--rules`, a reader is as strict as before: every act and pin must be
signed by a key the signer list names for its `recorded_by`, and anything else
fails the ledger (exit 4).

With `--rules`, a reader sorts each act into three:

- **Counted**: intact, signed by the key the list names for its principal, the
  principal is in the rules, the act's shape is right for it (a tool's act
  from a tool, a person's act from anyone else), and its kind is in the
  principal's remit.
- **Left out**: an act this gate does not trust, by a principal the list does
  not name with a key the list does not hold, or by a listed principal acting
  outside its rules. It is listed by `status`, `check` and `why`, and it
  changes no standing: a grant left out grants nothing, a release left out
  ends nothing.
- **A problem** (exit 4, as before): a malformed file, a broken signature, or
  a forgery of an identity the gate knows: an act whose principal the list
  names but whose key is not listed for it, or a key the list holds signing
  under a name it is not listed for.

Leaving an act out never makes a pass that its absence would not, and a gate
that trusts the scanner and the test runner is not stopped by the owner's
acts. `verify --rules` leaves nothing out: every act the rules would leave out
is a problem there, so CI, run with the rules that cover every signer of the
ledger, still trips on any act nobody may make.

Pins follow the same rule, and under `--rules` a pin counts only from a
principal the `pin` line names, or without one, from a principal the rules
name and do not declare a tool. A tool vouches for content; it never chooses
how content is hashed. A gate that counts only tools still names who pins:

```text
# a deploy gate: the scanner's acts count; the owner's agent pins the binder
kind  scan  scanner
tool  scanner
pin   trusted-agent
```

A ledger without a pin reads as `corpus@1` because it was made before pins. A
ledger whose every pin the rules leave out is not that ledger: its binder is
unknown to this gate, so it fails (exit 4) rather than read as `corpus@1`,
and `writ init` refuses rules that would leave the writer there.

### A gate's requirements: several entries, one verdict

```sh
writ check deliverable:search-v1 scan:9f3c2e1 --at "$SHA" \
  --signers gate/signers --rules gate/rules
```

`check` takes several entries, and passes only when each has a grant in force
that matches it at the commit. The rules decide whose grants count on each
kind, so this command already requires the owner on the deliverable and the
scanner on the scan. One command reads one ledger tip and gives one exit code:
0 when every requirement is met, 10 when one is not, and anything else, no
result, before either. A gate that ran several checks and combined their codes
in shell could read a no result as a fail.

`--by <principal>` after an entry names a signer whose own grant must be in
force on it, and may be given more than once: `writ check release:v1.2 --by
trusted-agent --by test-runner` needs both to have granted the release as it is.
It states the identity in the gate's own command, and it lets two signers
co-sign one entry, which per-kind rules alone cannot require. A `--by` naming
a signer the list does not hold, or one the rules shut out of the entry's
kind, is an error (exit 2): no act of its could ever count.

The fold is unchanged over counted acts: a release by any counted signer ends
every grant on the entry. For `--by`, the entry's standing is folded from that
signer's grants and every counted release. Give each voucher its own kind when
one voucher's release should not end another's grant.

With one entry and no `--by`, `check` prints exactly the line it always has.
With more, the first line is the verdict over all of them (`met: all 2
requirements at <commit>`, or `not met: 1 of 2 requirements at <commit>
(scan:9f3c2e1)`), and each requirement follows on its own line. Under
`--rules`, the acts on those entries that were left out are listed after.

### Tool acts: the tool, its result and its report

A person's act carries `by`, the person, and `words`, their exact words. A
tool has no words, and an act that carried invented ones would be a lie in the
field the provenance rule exists to protect. A tool's act carries instead:

```json
{
  "act": {
    "at": "2026-12-07T18:00:00Z",
    "at_commit": "<the commit the hash was computed at>",
    "binder": "corpus@1",
    "entry": "scan:9f3c2e1",
    "hash": "sha256:<64 hex>",
    "kind": "grant",
    "ledger": "<64 hex: the ledger's id>",
    "recorded_by": "scanner",
    "report": "sha256:<64 hex>",
    "result": "clean: 0 findings at HIGH or above",
    "source": "ci:scans/9f3c2e1.json",
    "tool": "trivy 0.58.1",
    "v": 4,
    "verb": "ratify"
  },
  "sig": {"alg": "ml-dsa-65", "key": "sha256:<64 hex>", "value": "..."}
}
```

- `tool`: the tool's name and version, as the tool reports them. It takes the
  place of `by`.
- `result`: the tool's verdict, one line. It takes the place of `words`.
- `report`: the SHA-256 of the tool's full output, the file the act rests on.
- `source`: where that output is kept, as for a person's act.

The provenance rule does not loosen. A person's act still carries words and a
source. A tool's act counts only under rules that declare its principal a
tool, so the agent that records a person's acts cannot make a wordless act
count, and a tool cannot make a person's act. A reader without rules refuses
a tool act outright (exit 4). `verify --sources <dir>` checks a tool act by
digest: the file its source names must hash to its `report`.

`why` shows a tool act as `by tool trivy 0.58.1, recorded by scanner` with its
result, report and source. `status` shows the tool and its result beside an
entry a tool's grant holds.

A tool act is written by a tool's writer clone, made with
`writ init --tool "<name> <version>"` in place of `--by`, and with
`--signers` and `--rules`, which must declare its principal a tool; the tool,
like the person, is configuration and never an argument an agent varies per
act. Its
acts take `--result`, `--report <file>` (writ records the file's SHA-256) and
`--source`, and refuse `--words`. A person's writer refuses `--result` and
`--report`. A tool's writer adopts a ledger and never pins. When the tool's
version changes, run `writ init` again with the new one: init adopts its clone
and rewrites the configuration.

A tool act is the same record version as a person's; it is told apart by its
keys. A writ from before tool acts refuses one as malformed, so an old gate
gives no result rather than counting it.

### Several writers

Each signer records from its own writer clone, with its own signing key and
its own deploy key; the forge's push allowlist names each deploy key. Writers
already re-create their unpublished acts on a moved tip, so two of them
writing at once lose nothing, and each stamps its acts after every act it has
seen, those its own rules leave out included, so a gate that counts them
folds its act after them. An act from another ledger dates nothing. Acts from two writers in one second fold by id.

A writer reads the ledger as a reader with its configured signer list and
rules does, and refuses to record onto one that fails it. So once a tool
records, a person's writer needs the rules too (`writ init --rules`): read
strictly, the tool's acts fail the ledger.

## Setting aside

One bad file anywhere on the branch, malformed, broken or forged, makes every
`check` give no result for every entry and every writer refuse to record. The
ways back that rewrite history are poor: deleting the file fails `verify` for
good, because the history now removes an act; force-pushing to before it
needs the forge's protection lifted, erases the event, and is undone by the
next `writ sync` of a writer clone that fetched the bad tip; deleting the
branch loses every approval. A set-aside repairs the ledger by appending a
signed record instead. This is mechanisms M1 and M2 of the ledger recovery
design; key retirement (M3) is "Retiring a key", and a branch whose paths
hold conflicting bytes is restored by the procedure below.

### The record

```json
{
  "aside": {
    "at": "2026-12-08T09:00:00Z",
    "authority": "recovery",
    "by": "Alex",
    "ledger": "<64 hex: the ledger's id>",
    "recorded_by": "ledger-recovery",
    "source": "incident:2026-12-08-forged-act",
    "target": "acts/2026/dc6c73210a52715c10b765b8b923c5f9228adf09336f31db02b1d539fa99f539.json",
    "target_sha256": "sha256:<64 hex: the SHA-256 of the target file's bytes>",
    "v": 3,
    "words": "this act was forged with the worker's key; Alex never approved 0003"
  },
  "sig": {
    "alg": "slh-dsa-sha2-128s",
    "key": "sha256:<64 hex: the recovery key's fingerprint>",
    "value": "<base64 signature>"
  }
}
```

It lives at `asides/<year>/<id>.json`, the id the SHA-256 of its canonical
bytes, rendered exactly as acts are; a reader refuses any other rendering or
path. It names its target by path and the SHA-256 of the file's bytes, so it
names a file whether or not the file parses, which an act id could not, it
cannot be moved onto another file, and a later rewrite that puts other bytes
at the path is not covered. A person's set-aside carries `by`, `words` and
`source`; a tool's set-aside of its own grant carries `tool`, `result`,
`report` and `source` in their place, as a tool's act does. `at` orders
nothing: a set-aside takes its target out whenever it was made, and the writer
stamps it from its clock.

### Two authorities

- **`own`**: signed under the acts' namespace, `writ-act@v1`, by the key the
  signer list names for its `recorded_by`. Its target must be a grant the
  reader counts, recorded by the same principal, of the same shape (a person's
  grant set aside with words, a tool's with its result). It can only take away
  standing its key created, so it gives that key no power it lacks: the key
  could already release the whole entry. It is a narrower release, which ends
  one grant and leaves every other on the entry, the signer's own approval of
  the original text and other signers' grants alike.
- **`recovery`**: signed under `writ-recover@v1` by a key whose signer-list
  line names that namespace explicitly, as an exact name and not a pattern:

  ```text
  trusted-agent   namespaces="writ-act@v1"     ml-dsa-65         MIIHsjALBglg...K1
  ledger-recovery namespaces="writ-recover@v1" slh-dsa-sha2-128s MDAwCwYJYIZI...KR
  ```

  A line with no `namespaces=` option, which lists a key for any namespace,
  does not qualify, so a writer's key listed plainly never gains the power,
  and a careless edit of the list grants less rather than more. Its target may be any file on the tip but a counted pin, which would
  change how every entry is hashed, the counted ledger record, which says
  which ledger this is, or a counted set-aside, which is never undone: a broken or forged file, a stray file, another signer's act, a
  release (which restores the grants it ended), or a set-aside that is itself
  a problem. Whether the owner's writer may also clear problem files is a
  setting of the signer list, not of writ: listing the owner's key with both
  namespaces by name gives it the power, which is faster and weaker. The
  recommended default is a separate key kept off the trusted agent's machine,
  of SLH-DSA-SHA2-128s: the key with the most power, which signs least, rests
  on the most conservative assumption writ has, the security of a hash
  function.

### What a reader checks

A set-aside counts when its signature verifies under its authority's
namespace by a key the list names for its principal (by name, for recovery),
its target is on the tip with exactly the named SHA-256, and its target is
one its authority may take out. A set-aside that breaks any of these is
itself a problem (exit 4): a bad recovery attempt stops the gate rather than
doing anything quietly, and a forged set-aside pushed with the protection off
is just another problem file, which the recovery key clears. Under `--rules`,
a set-aside by a principal and key the list does not know is left out like
any such act, so a gate whose list does not hold the recovery key does not
honour a recovery set-aside, and the problem it targets stays. An own
set-aside under rules counts only where its signer's acts could. Without a
signer list, a reader checks only that a set-aside is intact, as it does an
act.

Each counted set-aside takes its target out of every answer: counted acts,
left-out records and problems alike. The fold is otherwise unchanged. A
broken or forged file never counted, so setting it aside changes no standing;
it only lets the gate answer again. `status`, `why`, `check` (for the entries
it names) and `verify` list each file set aside, what it appears to be (an act
writ wrote, or a mangled file read loosely, its entry a hint and never
trusted), what the reader would have made of it, and the set-aside, with its
words and source. `why` shows an act set aside in the entry's history, marked.
`status --json` lists them under `set_aside`. `verify --sources` checks a file
set aside no further, and checks each set-aside's own words, or a tool's
report, against its source.

A set-aside only adds a file, so it never trips a gate's file witness, and it
never silences one: the witness is checked against every file at the tip,
set aside or not, after the set-asides apply, so a file that changed after
the gate accepted it fails the gate whatever sets it aside.

A gate still stops on a problem it has not been told to set aside. A broken
file could be hiding a release, and the entry named inside it is not
trustworthy, so scoping the stop to the entry a file names would let a
mangled release of one entry pass that entry.

### Writers

`writ set-aside <act id or path> --words ... --source ...` records the own
authority from a signer's writer clone, and refuses a release, another
signer's act and anything the writer does not count, naming the recovery key.
Like every other write, it refuses a ledger that fails verification.

`writ recover set-aside <path or id> --key <recovery key> --by <person>
--words ... --source ...` records the recovery authority through any writer
clone, which carries it to the forge because that clone holds the branch's
push key. The key is given at that moment, never configured, so the writer's
own key never gains its power. The principal is the one the writer's signer
list names for the key, or `--as`. The writer appends a recovery set-aside
onto a ledger with problems only when, with it added, no problem is new and at
least one is gone; nothing else is ever recorded onto such a ledger. It says
what the target appears to be and what the reader made of it, and warns when
it reads as a release: setting aside a legitimate release mangled by a tool
leaves the grants it was meant to end in force, so the operator records the
release again.

Stamping ignores files set aside, so a far-future act set aside no longer
moves later stamps.

There is no undo. A grant set aside by mistake is restored by the person
granting again, and a release set aside by mistake by recording it again.

`writ agent` tells an agent to report exit 4 to the person with the problem
lines, and never to set anything aside without the person's own words, nor to
run `writ recover`.

### Compatibility

A set-aside is version 3, naming its ledger as an act does. Version 2, which
writ 0.2.0 wrote, names none and counts only where the ledger record seals it;
version 1, signed by writ 0.1 with an SSH signature, is not read. writ 0.1.0
gives no result (exit 4) on a 0.2 ledger, set-asides or none, never a pass,
because it reads none of its records. `status --json` keeps its schema name and has the `set_aside`
list and `ledger.asides`.

## Retiring a key

Removing a key from the signer list turns every act and pin it signed into a
problem: `check`, `status` and `verify` give no result, and a writer re-made
with a new key can neither adopt the ledger nor record. Moving the new key to a
new principal fails the same way, through the pin. Keeping the old key listed
keeps the gate working, and then whoever still holds the old key keeps
counting: a release it signed after the rotation ends a grant, and `verify`
passes. Retirement keeps the old key's past and refuses its future. This is
mechanism M3 of the ledger recovery design.

### By a record set, not by a date

The cut cannot be a date. An act's `at` is its signer's own claim: a holder of
the old key can date an act inside any window, and the writer's stamping
cannot stop a key it does not hold. An expiry date on the key, such as
ssh-keygen's `valid-before`, is checked at verification time, not signing
time, so an expired key would fail every past signature; writ's signer list
has no such option. So the cut is a set of records:
the paths of every record the key signed, listed at a ledger tip the gate has
verified. A record's path is the hash of its content, so no record made later,
whatever time it claims, is in the set.

### The signer list

```text
trusted-agent                                    ml-dsa-65 MIIHsjALBglg...K2
trusted-agent retired="trusted-agent-k1.records" ml-dsa-65 MIIHsjALBglg...K1
```

`retired="<file>"` names the record set, a file in the signer list's own
directory (a relative path, no `..`). It is one ledger path per line, sorted,
after `#` comment lines that name the key and the tip it was listed at; blank
lines and comments are ignored, and a path listed twice or one that is not a
clean relative path is refused. A key is retired as a whole: every line that
lists it must retire it with the same set, so no line counts it in full beside
another that limits it. A list that breaks any of this, or names a set that is
missing, is an error (exit 2), never read as something looser. The option
keeps `namespaces=` beside it, so a retired recovery key keeps its namespace.

The other way, the old key off the list and its records in a file named by a new reader flag, would be as safe (a
gate that forgot the flag gives no result) but adds a flag to every reader
command; the option keeps the whole key story in the one file that is already
the root of trust. The record set lives with the gate's configuration, never on
the ledger, so no ledger record, by the new key or any other, can widen it.

### What a reader checks

- A record signed by a retired key counts as before when its path is in the
  set: its signature, principal and namespace are checked as for any key.
- Any other record it signs is left out of `status`, `check` and `why`, listed
  and counting for nothing, and is a problem for `verify`, as a record outside
  the signer rules is. Leaving it out of the gate is safe because the gate's own
  configuration explains it, and it keeps the gate answering while a holder of
  the old key with push access adds noise. A record under the retired key's
  principal signed by a key the list does not hold is still a forgery, a
  problem.
- A path in the set that is not a record on the tip is a problem (exit 4). The
  set was listed at a verified tip, so a missing record was removed since, a
  rewind across the old key's records that the tip alone now shows, or the set
  is wrong. No set-aside clears it: it is the gate's configuration disagreeing
  with the ledger, fixed in the configuration or by restoring the record.
- A set-aside counts or not by its own signer like any record, so a retired
  recovery key's later set-asides are left out and the problems they target
  stay.

### Listing the set

`writ retire-key --key <public key> --signers <file> [--rules <file>]
[--since <commit>] [--witness <file>] [--out <file>]` runs from any clone with
the ledger, with the signer list that still lists the key. It verifies the
ledger as `verify` does with the same trust, history, `--since` and
`--witness` checks, and lists nothing from a tip that fails (exit 4). It refuses
a list that already retires the key, and a key the list does not hold (exit
2). It lists every act, pin and set-aside on the tip signed with the key, and
the ledger record if the key signed it, read
before anything is sorted out, so a record already set aside is listed too; it
counts for nothing either way. `--out` writes a file that must not exist yet;
without it the set goes to stdout. It prints the signer-list line, or lines,
that retire the key with that file: the same principals and namespaces, with
`retired` added. `--key` takes the key's public key file or its private key
file.

A writer reads with its own signer list, so one whose list retires its key
refuses every act it would sign (exit 5: the act would not count), and `writ
init` refuses a retired key.

### Rotation and compromise

1. Make the new key (`writ keygen`) and re-make the writer with it (`writ
   init` on the same clone), with a new deploy key.
2. At a tip the gate has verified, list the old key's records with `writ
   retire-key` into a file beside the signer list.
3. In the signer list: the new key under the same principal, the old key's
   line marked retired and naming that file. The change and the file go
   through the gate's review together.
4. Take the old key's deploy key off the branch's push allowlist.

After a compromise, the same, then review the old key's records in the set
from the suspected time of compromise, ordered by the ledger commit that added
each and the forge's push log, never by `at`, and set aside each bad one with
the recovery key. Setting aside a thief's release restores the grants it
ended; setting aside a thief's grant ends it. If the set was frozen at a tip
that already held a thief's records, those are set aside the same way. The
recovery key and tools' keys retire the same way, and so does every key of
an algorithm writ stops trusting; see "Signing", "Changing algorithm".

One signer list per deployment keeps this whole: a gate whose list was not
updated still counts the old key fully.

### Compatibility

Every writ 0.2 reads `retired=`. writ 0.1.0 refuses any 0.2 signer list (exit
2), retired lines or none, because its keys are not OpenSSH keys, so no gate
left on 0.1 counts a retired key in full. `status` now heads its list of left-out records "left out by the
signer list or rules", since a retired key's later records are left out with
or without rules.

## The restore procedure

The owner of a ledger the forge lost, rewound or damaged follows one procedure,
written out with its commands in the README, "Restoring a ledger". It uses
only what writ already has, and adds no record: a set-aside handles a bad file
by appending, the writers handle a lost or rewound branch, and only a branch
whose paths hold other bytes needs history rewritten. This is mechanism M5 of
the ledger recovery design.

**Which case.** The owner's writer clone tells the cases apart, because it
holds the last ledger it published and compares the forge's against it.
`writ sync` says when the forge lost the branch or moved backwards, and
repairs both. It refuses, by path, a file the forge holds with other bytes,
and a forge commit it lacks that changes or removes a record, by path and
commit, and keeps its own tip either way. When it is in step, `writ verify`
in the same clone separates a bad file on the tip, a problem named by path,
from a history that changes or removes a file. When the writer is whole and a gate still fails, the gate's own state
is at fault, and its witness is seeded again. The gate's own output agrees:
no ledger, a witnessed file the tip lacks, a problem naming a file, or a
witnessed file that changed.

**A lost or rewound branch** is repaired by any writer clone's next sync:
re-published when the forge lost the branch, pushed again or united when the
forge lost commits. Acts never share a path, so the union loses nothing. A
gate with a file witness refuses the rewound tip until then, so it never
accepts a dropped release in between.

**A bad file** on a tip that is otherwise whole is set aside with the recovery
key (see "Setting aside"). The file stays, the history only adds, and every
gate answers again from the acts it counted before.

**Conflicting bytes at a path** are the one case appending cannot reach: a
writer's sync refuses the forge's file, every write stops, and a witnessed
gate refuses the tip. That holds whether the history was rewritten or the
change was committed on top of the writer's tip. The forge's administrator
lifts the branch protection and force-pushes the known-good tip T back, then
restores the protection:

1. Every writer stops, so none records while the branch is replaced.
2. T is the newest tip in a writer clone's reflog that verifies and holds
   every file each gate witnessed.
3. The damaged branch is kept as evidence, as a git bundle outside the forge.
4. T is pushed with a lease on the damaged tip, so nothing pushed since is
   overwritten.
5. Each writer clone whose branch changes or lacks a file of T is reset to T,
   and every writer syncs until it is in step.
6. Anything bad that T itself holds is set aside with the recovery key.

Before a writer takes any commit from the forge, a fast-forward included,
it reads each commit it lacks against that commit's parents. One that
changes or removes a record (an act, a pin, a set-aside or the ledger record)
is refused with
exit 4, naming the path and the commit, and the clone stays at its own tip.
So a file changed in a commit on top of the tip leaves every writer clone at
T, its branch tip. A clone that holds the change anyway, because it took it
before sync refused such commits or outside writ, is the one step 5 resets
before it syncs again; it would otherwise push the change back as a
fast-forward. A change to any other file on the branch, such as its
README.md, is taken as before and left to verification.

**Total loss**, the forge's branch and every writer clone gone, is rebuilt from
any copy of the files, a gate's depth 1 fetch included: one new orphan commit
of that tree, pushed. Signatures are on the records, so it verifies, a file
witness accepts it when it holds every file it lists, and a new writer clone
adopts it. A gate that keeps a commit for `verify --since` needs it reset, as
a reviewed change to the gate.

**A gate's witness** is seeded again only from a tip the gate has confirmed is
a writer clone's, after checking that tip against the old witness when that
can still be read: a reseed from a tip that lost files accepts the loss for
good, and is the one step here that can.

## Checks

The end-to-end tests in `internal/cli` (`checks_test.go`) hold writ to these,
by number:

1. Editing a binding field of an approved deliverable makes `status` exit 1;
   editing what does not bind does not.
2. The forge refuses a push to the `writ` branch from any credential but the
   writer's deploy key. This is the forge's half, set up on the real forge.
3. `check` finds the grant matching an entry at a commit, and none after an
   edit; reverting the edit brings the same grant back.
4. `verify --sources` finds each act's words in the capture its source names,
   up to wrapping, and refuses an act whose words are not there. Keeping the
   captures is the operator's half.
5. CI that checks out one commit and forgets the ledger fetch exits non-zero,
   never 0; with a depth 1 ledger fetch it verifies.
6. An act signed by a key not on the signer list is refused, and so is one
   edited after signing.
7. A rewound ledger tip is refused with `--since`, and so is a tip that
   descends from the witness but deletes an act.
8. A gate with a file witness refuses, from a depth 1 fetch, a tip that lost a
   file it accepted, such as a rewind that drops a release; without the
   witness that tip passes. A tip that holds other bytes at a witnessed path is
   refused too, a tip that only adds passes, and a missing witness is an
   error, never a fresh start (`witness_test.go`).

`aside_test.go` holds writ to the recovery design's checks for set-asides:

- A forged act set aside with the recovery key brings `check` back to exit 0
  with every approval kept, and the writer records again.
- The owner's key cannot sign a recovery record: the writer refuses it, and
  one pushed past the writer is a problem.
- A set-aside naming other bytes than the file holds is a problem.
- writ v0.1.0 gives exit 4, never 0, on a 0.2 ledger.
- A set-aside never silences the file witness: a witnessed file that changed
  fails the gate even once it is set aside.

`retire_test.go` holds writ to the recovery design's checks for key
retirement:

- Rotating a key with its record set keeps every approval it made, at the gate
  and for `verify`, and the writer re-made with the new key records again.
- An act the retired key signs after retirement, dated before it, is left out
  of `check` and `status` and is a problem for `verify`; keeping both keys
  listed would have counted it.
- A ledger missing a record the set names, from a rewind or a set naming a
  file never there, is a problem at the gate.
- `retire-key` lists nothing from a tip that fails verification, and writ
  v0.1.0 refuses a 0.2 signer list (exit 2), retired lines or none.

`transplant_test.go` holds writ to the ledger binding, with two lab ledgers
that trust one key, each made by its writer:

- An approval copied from one ledger onto the other grants nothing there:
  `check` exits 10 and lists it as from another ledger, `verify` exits 4,
  `status` and `why` list it, a depth 1 gate refuses it alike, and both
  ledgers' own approvals still count.
- A copied release ends nothing, and a copied pin pins nothing.
- A ledger record copied over the ledger's own is refused by the writer's
  sync, by `verify` and by a witnessed gate.
- A ledger writ 0.2.0 made, with an act copied in from another 0.2.0 ledger,
  gives no result until a person's writer seals it. The seal leaves the copy
  out, naming it, and keeps every approval the ledger made, at depth 1 too;
  `verify` reports the copy until the recovery key sets it aside; a 0.2.0
  gate and writer give no result on the sealed ledger; an act copied after
  the seal counts for nothing; and two writers sealing at once end with one
  ledger record.

The sealing tests build writ 0.2.0 from the repository's tag, and skip
without it.

`algchange_test.go` runs the README's "Changing signature type" end to end,
a writer moving from ML-DSA-65 to SLH-DSA-SHA2-128s and the recovery key
moving back: every old approval still counts after the move, an act the old
key signs later is left out, a list that still holds an unretired key of a
retired-only algorithm is refused, and a bad file signed with the old key is
set aside with the recovery key.

`format_test.go` holds writ to the cut-over to its own signatures: a record
writ 0.1 wrote is a problem, named as writ 0.1's, and an OpenSSH key is
refused by name by `init`, `recover`, `retire-key` and a writer configured
with one.

`restore_test.go` walks through the restore procedure with the commands the
README documents, one test per case: a branch the forge lost and one it
rewound, each repaired by the writer's sync; a bad file set aside with the
recovery key; conflicting bytes at a path, on a rewritten history and
committed on top of the tip (which every writer's sync refuses, naming the
file and the commit, and keeps its own tip), each restored by force-pushing
the known-good tip from the writer's reflog; a branch rebuilt
from a depth 1 copy of its files; and a gate's witness seeded again from a
writer clone's tip, after its old witness refuses a stale one.

## Not in this version

Migrating a kept ledger or a writ 0.1 ledger (a 0.1 ledger is reset; see the
README, "Moving from 0.1"), a gate setting naming the ledger id it expects,
which would let a depth 1 gate without a witness refuse a replaced ledger
record, the forge's branch protection, an external signer
for keys held in hardware, and the tooling that keeps captures of the
person's words for `--sources`. Checks
2 and 4's capture half need those and are set up where writ is deployed.
