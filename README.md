# writ

writ records a person's decisions about the plans and rules kept in a git
repository, and says which of them still stand. Each decision is an act:
signed, append-only, and kept on its own branch of the same repository.

writ records three acts:

- **approve** or **ratify** an entry: a grant, keyed to the entry's binding
  hash at a commit;
- **release** it: a retire, which ends every grant on the entry.

Each act names the entry, the verb, its binding hash and the binder that
computed it, the commit, when it happened, the person's exact words and where
they were said. Edit what binds after a grant and the grant no longer matches:
standing is derived on read, never stored in the entry. A merge gate or CI job
asks `writ check` whether the entry it is about to land on is still the one
that was approved.

More than one key can vouch. Besides the agent that records a person's acts,
a tool such as a security scanner or a test runner can hold a key and record
its own verdict on what it checked, carrying the tool, its result and a digest
of its report in place of words. A gate's signer rules say whose acts count on
which kinds, and one `writ check` can require several vouchers at once (see
"Several vouchers").

What an entry is, and which of its bytes bind, is a **binder**'s answer, not
writ's. A binder answers one question: for this id at this commit, what is the
binding hash, why can it not be bound, or is there no such entry. Any
executable named `writ-binder-<name>` that speaks the protocol is a binder;
`writ-binder-files`, built from this repository, approves plain files byte for
byte. The ledger pins the binder its readers must use. See
[docs/design.md](docs/design.md).

## Binds corpus entries by default

The default binder, `corpus@1`, is built in and binds
[corpus](https://github.com/pbleisch/corpus) entries: a tree of typed markdown
files, `docs/_schema/<type>.yaml` and one file per entry, whose schemas say
which fields bind. It computes corpus's `norm:1` binding hash, the same bytes
`corpus hash` prints, so a decision, policy or deliverable written with corpus
can be approved with writ, and editing a field that binds ends the approval
while editing the rest does not.

## Status

Version 0.3.0. writ signs every record
itself, with post-quantum keys: ML-DSA-65 for writers and SLH-DSA-SHA2-128s
for recovery keys (see "Keys" and [docs/cryptography.md](docs/cryptography.md)).
The on-branch formats (act version 4, pin version 3, set-aside version 3 and
the ledger record, version 1), the signer-list format and `corpus@1`'s hash
are fixed within their versions: a change to any of them is a new version.
The command line may still change.

**Every record names its ledger.** An act, pin or set-aside counts only on the
ledger it was recorded on, even where another ledger's signer list holds the
same key (see "Where acts live"). The 0.2.0 release wrote records that name
no ledger (act version 3, pin version 2, set-aside version 2): this writ gives
no result on a ledger 0.2.0 made until a person's writer seals it, and then
counts its records there alone. See "Sealing a 0.2.0 ledger".

**writ 0.2 reads no 0.1 ledger.** writ 0.1 signed with OpenSSH signatures,
and 0.2 neither reads them nor reads 0.1's signer lists and keys, so a ledger
recorded by 0.1 gives no result (exit 4) and its signer list is refused (exit
2). A 0.1 ledger is reset, not converted: see "Moving from 0.1".

## Driving writ from a script or agent

writ is meant to be driven by a script, an agent factory or a trusted agent.
Run `writ agent` for its instructions to them, in plain text that ships with
the binary: the roles, how to record a decision faithfully, every exit code and
what to do on each, the id syntax, and what never to do.

## Install

writ needs Go 1.27 or later to build.

```sh
go install github.com/pbleisch/writ/cmd/writ@latest
go install github.com/pbleisch/writ/cmd/writ-binder-files@latest   # the example binder, optional
```

Or from a clone:

```sh
CGO_ENABLED=0 go build -o writ ./cmd/writ
```

One static binary. Readers need only it, `git`, and the pinned binder when it
is not built in. Writers need the same: signing, key making and verification
are all built in.

## Quick start

This runs in an empty directory with `writ` and `git` on `PATH` and a clone of
this repository at `$WRIT_SRC`. It uses the invented corpus in
`testdata/lab` and a local bare repository standing in for the forge.

```sh
# A corpus repository and its forge.
git init -q --bare -b main forge.git
git init -q -b main corpus
cp -R "$WRIT_SRC/testdata/lab/docs" corpus/docs
git -C corpus add -A
git -C corpus commit -q -m "a corpus"
git -C corpus remote add origin "file://$PWD/forge.git"
git -C corpus push -q origin main

# The writer's signing key, and the signer list readers check acts against.
writ keygen --alg ml-dsa-65 --out signing-key
echo "trusted-agent $(cat signing-key.pub)" > signers

# The writer clone, and one approval recorded from it.
writ init --corpus "file://$PWD/forge.git" --dir writer \
  --key signing-key --as trusted-agent --by "Alex" --signers signers
writ -C writer approve deliverable:lab-feeder-step-one \
  --words "yes, approve step 1 as written" --source chat:2026-12-07

# Any clone reads it.
git -C corpus fetch -q
writ -C corpus status --signers signers
writ -C corpus check deliverable:lab-feeder-step-one --at HEAD --signers signers
```

`status` lists the deliverable as `approved` and `check` exits 0. Now edit a
line that binds, one of the deliverable's own statement:

```sh
sed -i.bak 's/on real data/on sample data/' corpus/docs/deliverable/lab-feeder-step-one.md
git -C corpus commit -q -am "loosen step 1"
writ -C corpus status --signers signers   # edited since approval, exit 1
writ -C corpus check deliverable:lab-feeder-step-one --at HEAD --signers signers   # exit 10
writ -C corpus why deliverable:lab-feeder-step-one
```

Revert the edit and the approval stands again, with no new act. An edit to the
deliverable's `## Plan` section, which its schema does not bind, never changes
its standing.

## Where acts live

On an orphan branch named `writ` in the corpus's own repository: one file per
act, `acts/<year>/<id>.json`, where the id is the SHA-256 of the signed act,
the signed binder pin, `pins/<id>.json`, any set-asides,
`asides/<year>/<id>.json`, and the signed ledger record, `ledger.json`. A
plain `git clone` or `git fetch` brings it, and nothing is configured in any
clone. Readers read the local `writ` branch or `origin/writ`, whichever
contains the other.

The ledger record gives the ledger its id, 32 random bytes `writ init` draws
when it starts the branch. Every act, pin and set-aside names that id in the
bytes it signs, so a record copied onto another ledger names an id that is not
that ledger's, whoever signed it. Readers leave it out and say so, and
`verify` reports it (see "Readers"). A ledger with no ledger record, or one
the reader does not count, gives no result (exit 4): nothing on it could tell
its own records from copies.

Each signer records acts from a writer clone `writ init` makes for it, in a
directory only that writer can reach and never in a repository a task agent
works in, and pushes each act as it records it. Most ledgers have one: the
agent that records a person's acts. The forge should protect the branch: a
push allowlist of the writers' deploy keys only, force push off (see
"Protecting the ledger").

## Keys

Keys are made, kept and retired by the person or the operator, never by an
agent. writ signs with two kinds:

- a **writer's key**, ML-DSA-65 (FIPS 204), one per signer: the agent that
  records a person's acts, or a tool;
- a **recovery key**, SLH-DSA-SHA2-128s (FIPS 205), held by the person, which
  sets aside a bad file (see "Setting aside").

### Generate

```sh
writ keygen --alg ml-dsa-65 --out ~/writ/keys/signing         # a writer's key
writ keygen --alg slh-dsa-sha2-128s --out /media/offline/recovery-key   # a recovery key
writ keygen --public ~/writ/keys/signing                      # its .pub line again
```

`keygen` writes the private key, PKCS#8 in PEM with mode 0600, and the public
key beside it in `<file>.pub`: one line, the algorithm and the base64 of the
key's SubjectPublicKeyInfo. It prints the key's fingerprint and a signer-list
line to fill in with the principal. `--alg` is required: a writer's key and a
recovery key use different algorithms. writ refuses an unknown algorithm, one
it no longer makes keys of, and an output file that exists (exit 2).

Keys made with OpenSSL 3.5 or later work too. OpenSSL writes an ML-DSA key
holding both the seed and the expanded key unless told otherwise, and writ
reads only the seed-only form:

```sh
openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -out signing-key
openssl pkey -in <key> -provparam ml-dsa.output_formats=seed-only -out signing-key   # convert one
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out recovery-key
chmod 600 signing-key recovery-key
writ keygen --public signing-key > signing-key.pub
```

### Store

- The private key is a file of mode 0600 in a directory only the writer's
  operating-system user reaches; writ refuses a key file its group or others
  can read. Run agents as another user, or in a sandbox, so they cannot read
  it (see "Trust" in [docs/design.md](docs/design.md)).
- There is no passphrase. An unattended writer cannot type one, so writ
  refuses an encrypted key (exit 2) and names the `openssl pkey` command that
  writes an unencrypted copy.
- The `.pub` line is public. It goes on the signer list (see "Signer list").

### Back up

- A writer's key needs no backup. If it is lost, make a new one and retire the
  old (see "Retiring a key"); nothing it signed stops counting.
- A recovery key must be backed up: it is the only way to clear a bad file
  without rewriting the ledger. It is small, under 200 bytes of PEM. Keep two
  copies offline in separate places, for example printed and on removable
  media, and never on a writer's machine.

### Rotate

Rotating a key is retiring it: the steps in "Retiring a key", with a new key
of the same algorithm. Rotate on suspicion of exposure, when an operator who
held the key leaves, and when an algorithm's status changes (see "Changing
signature type").

### The recovery key's custody

- The person holds it: not an agent, and not a writer clone.
- Its signer-list line names `namespaces="writ-recover@v1"` itself, and it is
  used only through `writ recover`.
- It is given on the command line, from offline media, at the moment of use,
  and the media is removed after.
- Its signer-list line is reviewed like any other change to the gate.

Listing the owner's own writer key for both namespaces instead is a weaker
deployment setting (see the end of "Setting aside").

## Writer

```sh
writ init --corpus ssh://git@forge.example/team/plans.git --dir ~/writ/plans \
  --key ~/writ/keys/signing --as trusted-agent --by "Alex" \
  --signers ~/writ/signers \
  --push-key ~/writ/keys/plans-deploy --binder corpus@1
```

`--key` is a writer's private key file from `writ keygen` (see "Keys"), and
`--signers` is the signer list readers use, which must list it, unretired,
for `--as`. `init` refuses an OpenSSH key, an encrypted key and a key of an
algorithm writ no longer signs with (exit 2). `--push-key` is different: it is
an SSH key, because git pushes to the forge over SSH, and writ never signs
with it.

`init` clones the corpus (no checkout), checks the key signs and verifies,
creates the `writ` branch on the forge with its ledger record or adopts the
existing one, and writes its configuration to `.git/writ/config.json` in that
clone. On a ledger writ 0.2.0 made, a person's writer also seals it (see
"Sealing a 0.2.0 ledger"); a tool's writer waits for that. It writes nothing
to the corpus's own branches. `--as` is the principal the key is listed under on
signer lists; `--by` is the person whose acts these are, and
`--tool "<name> <version>"` in its place makes a tool's writer (see "Several
vouchers"). `--rules` gives the writer the gate's signer rules: it reads the
ledger by them and refuses an act they would leave out. `--push-key` sets the
clone's `core.sshCommand` so it fetches and pushes with that key alone: that
ssh reads no ssh config file and offers no agent identities.

`--binder` pins the binder, signed, on the `writ` branch: `corpus@1` by default
on a new ledger. On an existing ledger it keeps the pin unless `--binder` names
another, which adds a new pin; every entry granted under the old binder then
reads as edited since its grant until it is granted again. init refuses a
binder it cannot open. With `corpus@1`, `--root` defaults to `docs` when
`docs/_schema` exists, else the repository root.

```sh
writ -C ~/writ/plans approve deliverable:feeder-step-one \
  --words "yes, approve step 1 as written" --source chat:2026-12-07
writ -C ~/writ/plans ratify decision:0001-notes-live-in-a-corpus \
  --words "..." --source decision:0001
writ -C ~/writ/plans release deliverable:feeder-step-one --words "..." --source ...
writ -C ~/writ/plans sync
```

Every write first syncs with the forge, asks the pinned binder for the hash at
`--at` (default: the forge's `main` tip, never a working tree), refuses an
entry the binder cannot bind (for `corpus@1`, a kind whose schema says
`hash: []` or that has no schema), signs the act in-process with the writer's
key under the namespace `writ-act@v1`, verifies the signature, checks the act
against the writer's own signer list and rules when it has them, commits one
file, and pushes. A writer whose
key is an OpenSSH key, as a writer made by writ 0.1 holds, records nothing
(exit 5) until it is made again with `writ init` and a key from `writ keygen`.
The act records the verb, so readers show an approved entry as approved and a
ratified one as ratified. Approving content this writer's signer has already
approved records nothing.

writ refuses to record anywhere but the configured clone: not in another clone,
not in a linked worktree of it, not in a copy of it. That is a guard rail; the
forge's allowlist is the fence.

If a push is lost because the forge moved, writ fetches, re-creates its own
unpublished act commits on the new tip and pushes again, never forcing. If the forge
lacks acts this clone had already published (a rewind), it commits the union of
both tips and says so; if the forge lost the ledger branch altogether, it
pushes the ledger this clone holds and says so. Two files at one path with
different bytes are refused, never merged, and so is any forge commit, even one
on top of this clone's tip, that changes or removes an act, pin, set-aside or
the ledger record (exit 4, naming the path and the commit): the clone keeps its own tip. An act recorded but not pushed is
reported (exit 5) until `writ sync` publishes it.

Each act is stamped one second after every act on the ledger, except one from
another ledger, when that is later than the writer's clock. writ refuses (exit 5) to stamp an act more than
a day past its clock, and names the act that dates the ledger that far ahead.

## Readers

```sh
writ status [--at <commit>] [--signers <file> [--rules <file>]] [--json] [--witness <file>]
writ check <entry> [--by <principal>]... [<entry> ...] --at <commit> --signers <file> [--rules <file>] [--witness <file>]
writ verify --signers <file> [--rules <file>] [--since <commit>] [--sources <dir>]
            [--witness <file> [--update-witness] | --seed-witness <file>]
writ why <entry> [--at <commit>] [--signers <file> [--rules <file>]]
writ hash <entry> [--at <commit>]
```

- `status`: standing for every entry the binder can bind, plus anything an act
  names. An entry reads not granted, approved or ratified (in the verb its grant
  was made with), edited since approval or ratification, or released. A granted
  entry the binder no longer holds keeps its standing and says so.
- `check`: the gate's question. Is a grant in force whose hash equals this
  entry's hash at this commit? The first line of output says why. Given
  several entries, it passes only when every one does (see "Several
  vouchers").
- `verify`: every act is well formed, signed by a key the signer list names
  for the act's `recorded_by`, and recorded on this ledger; every ledger
  commit only adds files; with
  `--since`, the ledger still contains a tip verified before (a rewind witness);
  with `--sources`, each act's words appear in the capture its source names,
  and each tool's report hashes to the digest its act recorded. A file set
  aside is checked no further; the set-aside's own words are checked instead.
- `--witness <file>` on `status`, `check` and `verify`: the gate's file
  witness, which lists every file of the last ledger tip the gate accepted. A
  tip that lacks one of them, or holds other bytes at one, fails verification.
  `verify --update-witness` rewrites it from a tip that verified, and
  `verify --seed-witness <file>` starts one (see "In CI").
- `why`: every act on one entry, oldest first, with words and source, or for a
  tool's act, the tool, its result, its report and source. An act set aside is
  shown in its place, marked, with the record that set it aside.
- `hash`: the entry's binding hash, from the pinned binder.

Every reader counts only records of the ledger it reads: an act, pin or
set-aside naming another ledger's id is left out of `status`, `check` and
`why`, listed under "from another ledger" and counting for nothing, so a
copied grant grants nothing, a copied release ends nothing and a copied pin
pins nothing, while the gate keeps answering from the ledger's own records.
`verify` reports each one as a problem (exit 4) until the recovery key sets it
aside (see "Setting aside"). `status --json` marks them `"foreign": true`
under `left_out`, and gives the ledger's id as `ledger.id`.

An entry is `kind:slug`, or a bare slug when exactly one kind answers to it.

Reader flags: `--branch writ`, `--remote origin`, `--ledger <rev>` to read a
specific revision as the ledger, and for `corpus@1` only, `--root <dir>`.

Every reader runs the binder the ledger pins: built in, or
`writ-binder-<name>` on `PATH`. A binder that is missing, describes itself as
another name or version, or prints an answer that breaks the contract is an
error (exit 2), never a pass.

writ checks only that name and version: it does not check the executable's
path, bytes or a signature. So whoever controls a reader's `PATH`, or can
write to a directory on it, controls what binds for that reader. A gate
should prefer the built-in `corpus@1`, which is never looked up on `PATH`, or
run writ with a fixed `PATH` and install external binders where only the
gate's owner can write. See [docs/design.md](docs/design.md), "Finding a
binder, and what writ checks" and "Trust".

`verify --sources <dir>` maps a source `scheme:path` to the file
`<dir>/scheme/path` (and a source with no scheme to `<dir>/path`). Words match
verbatim up to whitespace, so a wrapped capture still matches. A tool's source
is its report, and must hash to the act's `report`.

### Signer list

The signer list is writ's own format: one key per line,

```text
principals [options] <alg> <base64 SubjectPublicKeyInfo>
```

```text
# gate/signers
trusted-agent                                       ml-dsa-65         MIIHsjALBglg...
ledger-recovery namespaces="writ-recover@v1"        slh-dsa-sha2-128s MDAwCwYJYIZI...
trusted-agent   retired="trusted-agent-k1.records"  ml-dsa-65         MIIHsjALBglg...
```

- **Principals** are exact names, separated by commas. A pattern (`*`, `?`,
  `!`) is refused.
- **The key** is the `.pub` line `writ keygen` writes: the algorithm's name
  and the base64 of the key's SubjectPublicKeyInfo DER. The algorithm token
  must name the key's own algorithm, and an algorithm writ does not know is
  refused. Keys are compared by fingerprint, the SHA-256 of that DER.
- **Options**, separated by commas, are two. Every other is refused rather
  than ignored, so a list that relies on one stops the reader (exit 2)
  instead of being read as something looser:
  - `namespaces="..."` limits the namespaces the key may sign under. A line
    without it lists the key for any namespace. A recovery key is a line that
    names `writ-recover@v1` in it by name (see "Setting aside").
  - `retired="<file>"` retires the key: it counts only for the records the
    file beside the list names (see "Retiring a key").
- A key whose algorithm writ no longer trusts for new signatures
  (`retired-only` in [docs/cryptography.md](docs/cryptography.md)) must be
  retired on the list, or the list is refused (exit 2).
- An OpenSSH line, such as `ssh-ed25519 AAAA...` from writ 0.1's
  allowed-signers lists, is refused by name (exit 2): see "Moving from 0.1".

Lines that are blank or start with `#` are ignored.

### In CI

Depth 1 is enough, because every signature is on the record, not the history,
and every record names its ledger in the bytes it signs, so a copy from another
ledger is told at depth 1 as in a full clone:

```sh
git fetch --depth 1 "$SERVER/$REPO.git" refs/heads/writ:refs/heads/writ
writ verify --signers <signer list>
writ status --at "$SHA" --signers <signer list>
```

With several vouchers, pass `--rules <signer rules>` to both, with the rules
that cover every signer of the ledger. Forget the fetch and every reader exits
3, never 0.

This setup does not notice a rewind on its own. Anyone who can force the
ledger branch back, or rewrite it, can drop acts, and a dropped release puts
the grant it ended back in force: `check`, `status` and `verify` without
`--since` or `--witness` read only the tip, and pass. Two things detect it.
`writ verify --since <the last tip this gate verified>`, run from a clone with
the ledger's full history (at depth 1 it exits 4 because the old tip is not in
the clone, so it cannot tell a rewind from a new ledger); the gate keeps that
tip between runs. Or, from a depth 1 fetch, a file witness the gate keeps:

```sh
# Once, from a tip the gate trusts: a writer clone's, or one it verified.
writ verify --signers <signer list> --seed-witness <witness>

# Every gate run, pull requests included: reads the witness, never writes it.
writ verify --signers <signer list> --witness <witness>
writ check <entry> --at "$SHA" --signers <signer list> --witness <witness>

# After a merge, in a job on the protected branch only.
writ verify --signers <signer list> --witness <witness> --update-witness
```

The same holds for a tip whose ledger record was replaced, with another
ledger's record and that ledger's acts: it changes a file, which `verify` with
the history and a witnessed gate refuse, and which a depth 1 gate without a
witness reads as it finds it, the other ledger's acts counting.

The witness is one `<blob> <path>` line for each file of the last tip the gate
accepted, sorted by path. A tip that lacks a listed path, or holds another blob
at one, fails verification (exit 4); files the tip adds pass. It needs only the
tip's tree, so it works from a depth 1 fetch. A witness that is missing,
unreadable or malformed is an error (exit 2), never a fresh start: only
`--seed-witness` starts one, it refuses a file that exists, and like
`--update-witness` it writes only when the ledger verifies.

Where the witness is kept decides what it is worth:

- Store it where only the gate writes it: a state repository or store that the
  gate's own credential alone can write. Not the corpus, not the ledger branch,
  and not a cache or artifact a pull request's run can write.
- Update it only from a job a pull request cannot change, such as a run on the
  protected branch after a merge, never from a pull-request-triggered workflow.
  A pull request can edit the workflows it runs, so a job it triggers could
  write any witness.
- Seed it again only deliberately, from a writer clone's tip or a tip that
  holds every file of the old witness. Removing the witness and seeding it from
  a rewound tip accepts the rewind.

A gate's workflow that keeps these rules is in "Protecting the ledger".

## Protecting the ledger

The fence is the forge's. Two rules hold it: only the writers push the `writ`
branch, and nothing merges into the main branch without the gate's check.
The examples name the main branch `main`, keep the signer list at
`gate/signers` on it, and keep the witness in a separate state repository;
change the names to yours.

### GitHub

GitHub's rulesets do it, and they need a public repository or a paid plan
(GitHub Pro, Team or Enterprise for a private one). Two rulesets, one for each
branch.

The `writ` branch: creation, update, deletion and force push restricted, with
deploy keys as the only bypass.

```json
{
  "name": "writ ledger: writers only",
  "target": "branch",
  "enforcement": "active",
  "conditions": {"ref_name": {"include": ["refs/heads/writ"], "exclude": []}},
  "rules": [
    {"type": "creation"},
    {"type": "update", "parameters": {"update_allows_fetch_and_merge": false}},
    {"type": "deletion"},
    {"type": "non_fast_forward"}
  ],
  "bypass_actors": [{"actor_id": null, "actor_type": "DeployKey", "bypass_mode": "always"}]
}
```

The bypass lets every deploy key of the repository through, not only the
writers'. So the writers' keys must be the repository's only deploy keys with
write access: make any other read-only or remove it, and put a key a gate or
tool needs for something else on another repository. Add no other bypass, an
admin's or a role's included: whoever can bypass can rewind the ledger.

The main branch: pull request required, no deletion or force push, and the
gate's check required.

```json
{
  "name": "main: merge through the writ gate",
  "target": "branch",
  "enforcement": "active",
  "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"},
    {"type": "pull_request", "parameters": {
      "required_approving_review_count": 1,
      "dismiss_stale_reviews_on_push": false,
      "require_code_owner_review": true,
      "require_last_push_approval": false,
      "required_review_thread_resolution": false
    }},
    {"type": "required_status_checks", "parameters": {
      "strict_required_status_checks_policy": true,
      "do_not_enforce_on_create": false,
      "required_status_checks": [{"context": "writ check", "integration_id": 15368}]
    }}
  ],
  "bypass_actors": []
}
```

`writ check` is the job name in the workflow below, and 15368 is the GitHub
Actions app, so only a run of that workflow can pass the check. The strict
policy makes a pull request be up to date with `main` before it merges, so
the commit the gate checked is the one that lands. Code owner review, with a
`CODEOWNERS` line that names the signer list's owner for `gate/signers`, keeps
a pull request from changing whose acts count without that owner's approval.

Apply each with the REST API, from an admin's `gh` login:

```sh
gh api --method POST repos/<owner>/<repo>/rulesets --input writ-ruleset.json
gh api --method POST repos/<owner>/<repo>/rulesets --input main-ruleset.json
gh api repos/<owner>/<repo>/rulesets                  # each ruleset's id
gh api --method PUT repos/<owner>/<repo>/rulesets/<id> --input main-ruleset.json
```

`PUT` updates a ruleset in place. Or make them in the web UI, under
Settings, Rules, Rulesets, New branch ruleset, with the same rules and bypass
list.

### The gate's workflow

The gate as one workflow: a job on every pull request into `main` that reads
the witness and checks, and a job on each push to `main`, after a merge, that
updates the witness. The witness is the file `witness` in a state repository,
`vars.WITNESS_REPO` (`<owner>/<name>`), seeded once as "In CI" shows and
committed there. That is this gate's choice; any store works whose write
credential a pull request's run cannot get. Here, the state repository has two
deploy keys of its own: a read-only one, in the repository secret
`WITNESS_READ_KEY`, and a write one, in the secret `WITNESS_WRITE_KEY` of an
environment `writ-witness` whose deployment branches are `main` alone. A job a
pull request triggers, even one it edits to name that environment, runs on
another ref and never gets the write key. Neither key goes on the corpus
repository: there it could push the ledger.

```yaml
# .github/workflows/writ-gate.yml
name: writ gate

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

permissions:
  contents: read

defaults:
  run:
    working-directory: corpus

jobs:
  check:
    name: writ check
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    env:
      HEAD_SHA: ${{ github.event.pull_request.head.sha }}
      BASE_SHA: ${{ github.event.pull_request.base.sha }}
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          path: corpus
      - uses: actions/checkout@v7
        with:
          repository: ${{ vars.WITNESS_REPO }}
          ssh-key: ${{ secrets.WITNESS_READ_KEY }}
          persist-credentials: false
          path: state
      - uses: actions/setup-go@v7
        with:
          go-version: '1.27'
      - run: go install github.com/pbleisch/writ/cmd/writ@v0.3.0

      # The signer list comes from main, never from the pull request.
      - run: |
          git fetch --no-tags --depth 1 origin refs/heads/writ:refs/heads/writ "$BASE_SHA"
          git show "$BASE_SHA:gate/signers" > "$RUNNER_TEMP/signers"

      # Reads the witness, never writes it. This gate requires a grant on
      # every entry the binder binds at the pull request's head.
      - run: |
          writ verify --signers "$RUNNER_TEMP/signers" --witness ../state/witness
          entries=$(writ binder corpus list "$(git rev-parse --absolute-git-dir)" "$HEAD_SHA" |
            jq -r 'select(.hash) | .id')
          [ -n "$entries" ] || { echo "no entry binds at $HEAD_SHA"; exit 0; }
          # shellcheck disable=SC2086 # one argument per entry
          writ check $entries --at "$HEAD_SHA" --signers "$RUNNER_TEMP/signers" \
            --witness ../state/witness

  witness:
    name: writ witness
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    environment: writ-witness
    concurrency: writ-witness
    steps:
      - uses: actions/checkout@v7
        with:
          path: corpus
      - uses: actions/checkout@v7
        with:
          repository: ${{ vars.WITNESS_REPO }}
          ssh-key: ${{ secrets.WITNESS_WRITE_KEY }}
          path: state
      - uses: actions/setup-go@v7
        with:
          go-version: '1.27'
      - run: go install github.com/pbleisch/writ/cmd/writ@v0.3.0

      # Writes the witness only when the ledger verifies against it.
      - run: |
          git fetch --no-tags --depth 1 origin refs/heads/writ:refs/heads/writ
          writ verify --signers gate/signers --witness ../state/witness --update-witness
          tip=$(git rev-parse --short writ)
          cd ../state
          git add witness
          git diff --cached --quiet && exit 0
          git -c user.name="writ gate" -c user.email="writ-gate@example.invalid" \
            commit -q -m "witness at $tip"
          git push -q
```

The check job's exit is `check`'s: 0 passes, 10 fails, anything else gives no
result and fails too. It lists entries with the built-in `corpus@1`, so it
fits a ledger that pins it; a gate that requires named entries passes them to
`writ check` instead. With the state repository private, a pull request from
a fork, which gets no secrets, cannot read the witness and fails, so the gate
never passes what it could not check. The `witness` job fails, and leaves the
witness as it was, when the ledger no longer holds what the witness lists:
that is a rewind to look into before anything else (see "Restoring a
ledger").

### Gitea and Forgejo

A branch protection rule on each branch, in the repository's Settings,
Branches, or with the API:
`POST /api/v1/repos/<owner>/<repo>/branch_protections` with the JSON below.

The `writ` branch: push restricted to an allowlist that names no user or team
and lets deploy keys with write access push.

```json
{
  "rule_name": "writ",
  "enable_push": true,
  "enable_push_whitelist": true,
  "push_whitelist_usernames": [],
  "push_whitelist_teams": [],
  "push_whitelist_deploy_keys": true
}
```

Like GitHub's bypass, the deploy key option lets every deploy key with write
access through, so the writers' keys must be the repository's only deploy
keys with write access.
Forgejo refuses a force push and a deletion on any protected branch. Gitea
does too unless the rule turns them on: leave `enable_force_push` and
`enable_deletion` off.

The main branch: no direct push, and the gate's check required.

```json
{
  "rule_name": "main",
  "enable_push": false,
  "enable_status_check": true,
  "status_check_contexts": ["writ gate / writ check (pull_request)"],
  "block_on_outdated_branch": true
}
```

The context is the check's name as the forge shows it on a pull request. Add
`"block_admin_merge_override": true` on Gitea, or `"apply_to_admins": true` on
Forgejo, so an admin cannot merge past the check. The workflow above adapts to
their Actions, which have no environments: keep the witness's write key where
no pull request's run can reach it, for example by updating the witness from a
host only the gate's owner runs.

## Binders

```sh
writ binder test [--binder <name>@<version>] [--at <commit>] [--vectors <dir>]
writ binder corpus describe
writ binder corpus list [--root <dir>] <git-dir> <commit>
writ binder corpus bind [--root <dir>] <git-dir> <commit> <id>
```

- `binder test`: the conformance test, for the pinned binder or the one
  named. It describes itself as named; `list` follows the protocol (ids pass
  writ's syntax, hashes are `sha256:<64 hex>`, no id twice); two runs print the
  same bytes; a checkout of the commit with every file changed lists the same;
  `bind` agrees with `list` and exits 3 for an entry it does not hold; and each
  golden vector in `--vectors` passes. Exit 4 when a check fails.
- `binder corpus`: the built-in `corpus@1`, served over the protocol an
  external binder speaks. It is the reference implementation, and an external
  binder can wrap it.

An external binder is an executable named `writ-binder-<name>`:

```text
describe                        -> {"binder":"<name>","version":N}
list <git-dir> <commit>         -> per line {"id","path","hash"} or {"id","path","unbindable"},
                                   plus {"problem","detail"} for what is not an entry
bind <git-dir> <commit> <id>    -> one such line; exit 3 = no such entry
```

It reads the commit with `git ls-tree` and `git cat-file`, never a working
tree, and is deterministic. `cmd/writ-binder-files` is the worked example:
every regular file is an entry `file:<path>`, hashed as the SHA-256 of its
bytes with line endings and a byte-order mark normalized. The full contract is
in [docs/design.md](docs/design.md), "The binder contract".

## Several vouchers

A gate keeps signer rules beside its signer list and passes them as
`--rules`: whose acts count, on which kinds, and which signers are tools.

```text
# gate/rules
kind     deliverable   trusted-agent
kind     scan          scanner
default  trusted-agent
tool     scanner
```

`kind` names the signers of one kind, `default` those of every kind no `kind`
line names, `tool` the signers that are tools, and an optional `pin` line the
signers whose binder pins count (without one, any principal named here that is
not a tool). Each key vouches only for what it owns: here the owner's agent
cannot ratify a scan, and the scanner cannot approve a deliverable.

A tool records from its own writer clone, and records its result and report,
never words:

```sh
writ init --corpus ssh://git@forge.example/team/plans.git --dir /ci/ledger \
  --key /ci/keys/scanner --as scanner --tool "trivy 0.58.1" \
  --signers gate/signers --rules gate/rules --push-key /ci/keys/ledger-deploy
writ -C /ci/ledger ratify scan:9f3c2e1 --at "$SHA" \
  --result "clean: 0 findings at HIGH or above" --report scan.json \
  --source ci:scans/9f3c2e1.json
```

The merge gate requires both vouchers in one command, with one exit code:

```sh
writ check deliverable:search-v1 scan:9f3c2e1 --at "$SHA" \
  --signers gate/signers --rules gate/rules
```

`--by <principal>` after an entry requires that signer's own grant on it, and
given twice lets two signers co-sign one entry. Under `--rules`, an act by a
signer the gate does not trust, or one outside its rules, is left out: listed,
never counted, failing nothing. A forgery of a signer the list names still
fails the ledger, and `verify --rules` reports every act the rules would leave
out. Without `--rules`, every reader is as strict as before, and refuses a
tool's act. Once a tool records, re-run `writ init` for the owner's writer with
`--rules` too. The full design is in [docs/design.md](docs/design.md),
"Several vouchers".

## Setting aside

One bad file on the ledger, a malformed or forged act, stops every gate (exit
4) and every writer. Deleting it fails `verify` for good, and force-pushing it
away erases the event and needs the forge's protection lifted. A **set-aside**
repairs the ledger by appending instead: a signed record, `asides/<year>/<id>.json`,
that names one file by its path and the SHA-256 of its bytes and takes it out
of every answer, while the file stays on the branch.

```sh
# the person makes the recovery key on offline media, and lists it for the
# recovery namespace by name
writ keygen --alg slh-dsa-sha2-128s --out /media/offline/recovery-key
echo "ledger-recovery namespaces=\"writ-recover@v1\" $(cat /media/offline/recovery-key.pub)" >> signers

# the operator, holding the recovery key, through the owner's writer clone
writ -C ~/writ/plans recover set-aside acts/2026/dc6c7321...f539.json \
  --key /media/offline/recovery-key --by "Alex" \
  --words "this act was forged with the worker's key; Alex never approved 0003" \
  --source incident:2026-12-08-forged-act
```

The gate then answers again from exactly the acts it counted before the bad
file landed, every approval kept. `status`, `why`, `check` (for the entries it
names) and `verify` list each file set aside, what it appears to be, and the
record that set it aside, with its words and source.

Two authorities may set a file aside:

- **A signer, its own grant**: `writ set-aside <act id or path> --words ...
  --source ...` from its writer clone ends one grant it recorded, such as an
  approval of an edit recorded by mistake, and leaves every other grant on the
  entry, which `release` would have ended too. It is signed like an act; a
  tool's writer gives `--result` and `--report` in place of `--words`.
- **The recovery key**: `writ recover set-aside <path or id> --key <key> --by
  <person> --words ... --source ...` sets aside any file but a counted pin, the
  counted ledger record or a counted set-aside: a broken or forged file, a stray file, another signer's
  act, or a release (which restores the grants it ended). It is signed under
  `writ-recover@v1` by a key whose signer-list line names that namespace
  itself; a line with no `namespaces=` option, which lists a key for any
  namespace, does not qualify, so a writer's key listed plainly is never a
  recovery key. Make the recovery key SLH-DSA-SHA2-128s, the most conservative
  algorithm writ has, because it has the most power and signs least. It is
  given on the command line, never configured, and is kept off the writer's
  machine (see "The recovery key's custody"). The command runs in the writer clone
  because that clone holds the branch's push key, and it shows what the file
  appears to be: setting aside a mangled real release leaves its grants in
  force, so record the release again.

A set-aside that breaks a rule, signed by another key, naming other bytes than
the file holds, or naming a file it may not take out, is itself a problem
(exit 4): a bad recovery stops the gate rather than doing anything quietly.
Under `--rules`, a recovery set-aside by a key the gate's signer list does not
hold is left out, so a gate that lists no recovery key does not honour one. A
writer records a recovery set-aside onto a ledger that fails verification only
when it clears at least one problem and adds none, so a ledger with several
bad files is cleared one file at a time. A file set aside no longer dates the
ledger, so a writer stopped by a far-future act stamps from its clock again.
A set-aside only adds a file, so it never trips a gate's `--witness`, and it
never silences one: a witnessed file that changed fails the gate even once it
is set aside.
There is no undo: a grant set aside by mistake is granted again, a release set
aside by mistake is recorded again.

Listing the owner's own key with both namespaces,
`trusted-agent namespaces="writ-act@v1,writ-recover@v1" ...`, lets the
owner's writer clear problem files itself. That is a deployment setting and a
weaker one: the default is a separate recovery key.

## Retiring a key

Removing a key from the signer list makes every act and pin it signed a
problem, so the gate gives no result; keeping it listed lets whoever still
holds it keep acting. Retire it instead: the key keeps counting for the
records it signed up to the retirement, and for nothing it signs after. The
cut is a frozen set of records, never a date, because an act's time is its
signer's own claim.

```sh
# From a gate clone, with the signer list that still lists the old key: list
# every record it signed, at a ledger tip that verifies.
writ retire-key --key k1.pub --signers gate/signers [--rules gate/rules] \
  --out gate/trusted-agent-k1.records

# gate/signers: the new key, and the old key's line marked retired
trusted-agent                                      ml-dsa-65 MIIHsjALBglg...K2
trusted-agent retired="trusted-agent-k1.records"   ml-dsa-65 MIIHsjALBglg...K1
```

`k1.pub` is the old key's public key file; its private key file works too.

`retire-key` verifies the ledger first, as `verify` does with the same
`--signers`, `--rules`, `--since` and `--witness`, and lists nothing from a tip
that fails (exit 4). The record set holds one ledger path per line, every act,
pin and set-aside the key signed and the ledger record if it signed that, those
set aside included, after comment
lines naming the key and the tip. It prints the signer-list line to use. The
file lives beside the signer list, named relative to it, and is reviewed with
it; it is never on the ledger, so no record can widen it.

With the key retired:

- A record it signed counts only if its path is in the set. A path is the hash
  of the record's content, so a record made later, whatever time it claims, is
  never in it. Any other record it signs is left out of `status`, `check` and
  `why` (listed, counting for nothing) and is a problem for `verify`.
- A record the set names that is not on the ledger is a problem (exit 4): the
  ledger lost a record the gate verified, or the set is wrong.
- A key is retired on every line that lists it, with one record set; a list
  that retires it on one line and not another, names a file outside the list's
  directory, or names a set that is missing or malformed is an error (exit 2).
- `writ init` refuses a retired key, and a writer whose own signer list
  retires its key records nothing (exit 5).

A routine rotation: make the new key (`writ keygen`, see "Keys"), list the old
key's records, change the signer list as above, re-make the writer with the
new key (`writ init` on the same clone), and take the old key's deploy key off
the branch. After a compromise, do the same, then review the old key's records
in the set from the suspected time of compromise, ordered by the ledger commit
that added each and the forge's push log, never by `at`, and set aside each
bad one with the recovery key. The recovery key and tools' keys retire the
same way. Moving a key to another algorithm is the same retirement; see
"Changing signature type".

## Changing signature type

writ can move a ledger from one signature algorithm, A, to another, B: for
example off ML-DSA-65 if it is weakened, or a recovery key off
SLH-DSA-SHA2-128s. It is the key retirement above, done for every key of A,
with no record rewritten and no approval lost. Each algorithm's status is in
[docs/cryptography.md](docs/cryptography.md). `TestAlgorithmChangeRunbook`, in
`internal/cli/algchange_test.go`, runs these steps in this order, in both
directions between the two algorithms writ knows.

0. **writ learns B.** If writ does not know B, a writ release adds it. Both
   ML-DSA-65 and SLH-DSA-SHA2-128s are known, so a move between them starts at
   step 1.
1. **Upgrade every reader and gate** to a release that knows B, before any B
   key is listed. A writ that does not know B refuses the list (exit 2)
   rather than misreading it.
2. **Make a B key for each principal**: each writer, each tool and the
   recovery key, with `writ keygen --alg <B> --out <file>`.
3. **List each A key's records**, from a gate clone, with the signer list
   that still lists the A key:

   ```sh
   writ retire-key --key <a key>.pub --signers <list> --out <principal>-<alg>.records
   ```

   It lists nothing unless the ledger verifies.
4. **Edit the signer list, through the gate's review**: add the B key's line,
   replace the A key's line with the line `retire-key` printed, which carries
   `retired="<principal>-<alg>.records"`, and commit the record set beside the
   list.
5. **Re-make each writer on B**: `writ init --key <b key>` on the writer's
   clone, or in a fresh directory. `init` checks that the list holds the key,
   unretired.
6. **Retire the algorithm, if A is to go entirely.** A writ release marks A
   `retired-only`. Upgrade each gate to it only after steps 2 to 5: a gate
   whose list still holds an unretired A key stops with exit 2 and gives no
   result, `writ init` refuses an A key, and `writ keygen` makes none.
7. **If A is broken later**, nothing more is needed: A's records count only by
   their paths in the record sets, and a forgery's path is new. **If A may
   have been broken before step 3**, list A's records added after the
   suspected time, by ledger commit and the forge's push log, and set each bad
   one aside with the recovery key (`writ recover set-aside`). If the recovery
   key is itself of A, move it first, by steps 2 to 5.

## Sealing a 0.2.0 ledger

writ 0.2.0's records name no ledger, so nothing in them tells a record made on
a ledger from one copied in from another ledger whose signer list holds the
same key. This writ gives no result on such a ledger (exit 4, "the ledger has
no ledger record") until a person's writer seals it, once:

```sh
writ init --corpus <forge> --dir <the owner's writer clone> --key ... --as ... --by ... --signers ...
```

with the flags it was made with. init writes the ledger record: a new ledger
id, and the path of every record already on the branch, signed. Those records
keep counting, on this ledger and no other; one copied in later, or from a
ledger sealed elsewhere, is not on the list and counts for nothing. init
refuses to seal an act whose `at_commit` is not a commit of this corpus,
neither in its clone nor on the forge: it was recorded against another
repository and copied in. init names each, as a warning; it counts for
nothing, and `verify` reports it until the recovery key sets it aside. A copy
from a ledger of a fork, which shares this corpus's commits, is not caught
that way: if one may have been copied in, read `writ why` for each entry
before sealing.

Then:

1. Upgrade writ for every other writer, tools' included. Each reads the
   ledger's id from its record when it writes, and needs no new `init`. A
   writer still on 0.2.0 records nothing on the sealed ledger (exit 4).
2. Upgrade every gate. A gate on 0.2.0 gives no result on the sealed ledger
   (exit 4), and one on this writ none on an unsealed one, never a pass, so
   seal and upgrade the gates together. The seal only adds a file, so a gate's
   witness accepts it, and `verify --since` passes over it.

If two writers seal at once, the one whose push loses takes the other's ledger
record, and says so.

## Moving from 0.1

writ 0.2 reads no ledger, signer list or key from writ 0.1, so a 0.1 ledger is
reset onto 0.2 rather than converted. Each step is the person's or the
operator's, never an agent's:

1. **Take stock**, with writ 0.1: from a gate clone, `writ status --signers
   <0.1 list>` names every grant in force, with its words and source (`writ
   why`). Decide which still stand: the reset records only those.
2. **Keep the old ledger** as evidence. Bundle it, or push it to a branch the
   gate never reads, such as `writ-0.1`:

   ```sh
   git -C <clone> bundle create writ-0.1.bundle refs/remotes/origin/writ
   ```

3. **Upgrade** every writer, reader and gate to writ 0.2.
4. **Make new keys** (see "Keys"): an ML-DSA-65 key for each writer and tool,
   and an SLH-DSA-SHA2-128s recovery key.
5. **Write a new signer list** in the 0.2 format (see "Signer list") and
   review it as any gate change.
6. **Start a new ledger branch**: with the forge's protection lifted, delete
   the `writ` branch, then `writ init` each writer with its new key, in a
   fresh directory; the first creates the branch, its ledger record and its
   pin. Put the protection back.
7. **Record again** each grant that still stands, with the person's original
   words and source, from its writer clone, at the commit it was granted at
   when that content still binds the same (`--at <commit>`).
8. **Reset each gate's state**: seed its witness again from the new tip, and
   reset any commit it keeps for `verify --since`, as reviewed changes.

A gate on 0.2 gives no result on the old ledger (exit 4), and one left on 0.1
gives none on the new ledger or list (exit 2 or 4), never a pass. Between the
delete and the first `init` of step 6, every reader exits 3.

## Restoring a ledger

When a gate gives no result (exit 4, or no ledger where there was one), find
which case it is from the owner's writer clone, in this order:

1. `writ -C <writer clone> sync`:
   - "the forge no longer has the ledger branch", then "pushed the ledger": the
     forge lost the branch, and `sync` re-published it. Nothing more to do.
   - "the forge's ledger moved backwards" or "lacked acts", then "pushed the
     ledger" or "committed their union": the forge was rewound or rewritten
     without some files, and `sync` put them back. Nothing more to do.
   - exit 5, naming a path that "differs between this clone and the forge" or
     holds "different bytes": a path holds other bytes than it did. Restore
     the known-good tip, below.
   - exit 4, "refusing the forge's ledger", naming a path and a commit that
     "changes it" or "removes it": a commit on top of the ledger edits a
     record. `sync` took nothing and this clone stays at its own tip, which is
     the known-good tip. Restore it, below.
   - in step: go on.
2. `writ -C <writer clone> verify --signers <signer list>`:
   - a commit that "changes" or "removes" a file: the same, and this clone
     holds the change, taken before `sync` refused such commits or outside
     writ. Restore the known-good tip.
   - a problem naming a file, such as a key not on the signer list, a
     signature that does not match, or a file not in canonical form: a bad
     file on the tip. Set it aside with the recovery key (see "Setting aside").
   - exit 0: the ledger is whole. A gate that still fails is failing on its
     own state: a witness that is missing or damaged (exit 2), or one that
     lists a file this tip lacks or changed. Seed it again, below, after
     finding out why.

If no writer clone survives and the forge has no branch, rebuild it from its
files, below. After every case, run the gate again and update its witness from
the job that keeps it (see "In CI").

### Restore the known-good tip

For a ledger whose paths hold conflicting bytes. A force push needs the forge's
branch protection lifted, so this is the forge administrator's job, with the
owner's writer clone.

1. Stop every writer: run no `writ` in any writer clone until step 5 is done.
   `sync` refuses a forge commit that changes or removes a record, but a clone
   that already holds such a change would push it back after step 4.
2. Find the known-good tip T: the newest tip in a writer clone's reflog that
   verifies. It must hold every file each gate's witness lists.

   ```sh
   git -C <writer clone> reflog --format=%H refs/heads/writ
   writ -C <writer clone> verify --signers <signer list> --ledger <commit>   # exit 0: a candidate
   writ -C <writer clone> verify --signers <signer list> --ledger <T> --witness <a gate's witness>
   ```

3. Keep the damaged branch as evidence:

   ```sh
   git -C <writer clone> fetch origin
   git -C <writer clone> bundle create ledger-damaged.bundle refs/remotes/origin/writ
   ```

4. Lift the branch protection, push T back, and put the protection back:

   ```sh
   git -C <writer clone> push --force-with-lease=writ:<damaged tip> origin <T>:refs/heads/writ
   ```

   `<damaged tip>` is `git -C <writer clone> rev-parse refs/remotes/origin/writ`,
   so the push fails rather than overwrite anything pushed since.
5. In every writer clone, reset the branch if it holds a file T changes or
   lacks, then sync. `sync` must say the ledger is in step:

   ```sh
   git -C <clone> fetch origin
   git -C <clone> diff --name-only --diff-filter=MD origin/writ writ   # prints anything: reset
   git -C <clone> update-ref refs/heads/writ origin/writ
   writ -C <clone> sync
   ```

   An act a clone recorded on top of the damaged tip is lost by the reset; it
   is in the evidence bundle, and the person records it again.
6. Set aside, with the recovery key, anything bad that T itself holds.

### Rebuild from the files

If no writer clone survives but a copy of the ledger's files does, even a gate's
depth 1 fetch, commit that tree as a new history and push it, with the
branch protection lifted as above. Signatures are on
the records, so it verifies, and each gate's witness accepts it when it holds
every file the witness lists:

```sh
# writ is the copy's ledger branch; commit-tree prints the new commit
git -C <copy> commit-tree 'writ^{tree}' -m "restore the writ ledger from <where the copy came from>"
git -C <copy> push <forge> <the commit it printed>:refs/heads/writ
writ init --corpus <forge> --dir <new writer clone> ...   # adopts the restored ledger
```

A gate that keeps a commit for `verify --since` needs it reset to the new tip,
as a reviewed change to the gate.

### Seed a gate's witness again

From a tip the gate has confirmed is a writer clone's. Keep the old witness,
and if it is readable check the tip against it first: exit 0 means the tip
holds everything the gate accepted, and exit 4 lists each witnessed file the
tip lacks or changed, each of which the incident must explain, or the tip is
not the good one.

```sh
writ -C <writer clone> sync                       # in step
git -C <writer clone> rev-parse refs/heads/writ   # the gate's git rev-parse writ must print the same
mv <witness> <witness>.old
writ verify --signers <signer list> --witness <witness>.old
writ verify --signers <signer list> --seed-witness <witness>
```

Seeding from a tip that lost files accepts that loss for good.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | ok |
| 1 | `status`: something granted was edited since its grant |
| 2 | error: bad usage, or writ could not read what it needed, including a pinned binder that is missing, misnamed or breaks its contract, a `--witness` file that is missing, unreadable or malformed, a signer list whose retirement is unclear or whose record set is missing or malformed, a signer list with an OpenSSH line, an unknown algorithm or an unretired key of a `retired-only` algorithm, a key file that is missing, unreadable, too open, encrypted or in OpenSSH's format, given to `init`, `recover` or `retire-key`, `init` with a retired key or one of a `retired-only` algorithm, and a `keygen` refused (an unknown or `retired-only` algorithm, or a file that exists) |
| 3 | no ledger in this repository (never reported as an empty one) |
| 4 | the ledger fails verification: a malformed act, pin, set-aside or ledger record, including one whose signature envelope is malformed or names an algorithm writ does not know, and every record writ 0.1 wrote; a ledger with no ledger record, as writ 0.2.0 made one until it is sealed, or one whose record the reader does not count; a record the ledger record seals that the ledger lacks; a bad or unlisted signature, a set-aside that breaks its rules, a history that edits or removes an act, or a forge commit that does so, which `sync` will not take; a rewind, a file the `--witness` lists that the tip lacks or holds other bytes at, words missing from their source or a report that does not match; a tool's act read without `--rules`; a record a retired key's record set names that the ledger lacks; under `--rules`, every pin left out; and for `verify`, any record the rules leave out, a retired key signed outside its record set, or another ledger recorded; a write onto such a ledger, or a recovery set-aside that clears none of its problems; or `binder test` found a check the binder fails |
| 5 | a write refused: outside the writer clone, an entry the binder cannot bind, nothing in force to release, an act not published, an act the writer's own signer rules would leave out or signed by a key its signer list retires, an act or pin that would be stamped more than a day past the writer's clock, a binder init cannot open, a ledger on which init counts no pin (its signer list fails every pin, or its rules leave them all out), a tool's writer with no ledger to adopt or on a ledger not yet sealed, a set-aside of what its authority may not take out (another signer's act or a release by `set-aside`, a counted pin, the counted ledger record or a counted set-aside by `recover`), a key that is not a recovery key, a set-aside that would add a problem, a writer whose own key cannot sign (unreadable, in OpenSSH's format as a writer made by writ 0.1 holds, or of a `retired-only` algorithm) |
| 10 | `check`: no grant in force for an entry as it is |

A gate should read 0 as a pass, 10 as a fail and anything else as no result.

## Development

```sh
go test ./...
golangci-lint run ./...
```

The end-to-end tests in `internal/cli` build a lab corpus from
`testdata/lab` (an invented corpus with a few kinds and entries), push it to a
local `file://` forge, and run the design's checks against it, with `corpus@1` and
with `writ-binder-files`, which they build. They need `git`, and nothing else:
writing, signing and key making are in-process, and CI runs them with no
`ssh-keygen` on `PATH`. `internal/sig` checks each algorithm against NIST's
known-answer vectors, and its live round trips with OpenSSL run when an OpenSSL
3.5 or later is on `PATH` (set `WRIT_TEST_REQUIRE_OPENSSL=1` to fail rather
than skip without one).
`internal/canonical/testdata/golden` holds kept's own outputs; see its README.
`internal/corpusbinder` holds `corpus@1` to them through the binder seam.

## Licence

MIT. See [LICENSE](LICENSE).
