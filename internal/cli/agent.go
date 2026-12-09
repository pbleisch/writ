package cli

// agentGuide is what writ agent prints: writ's instructions for the script,
// agent factory or trusted agent that drives it. It is compiled into the
// binary, so it always describes the binary that prints it. Keep it plain
// text, keep it brief, and keep every flag and exit code in it true to the
// code: TestAgentGuide checks the exit codes.
const agentGuide = `writ agent guide

This is for a script, an agent factory or an agent that drives writ. It ships
inside this writ binary and describes this binary. writ records acts of
authority on a git corpus, signed, on the corpus's writ branch, and says what
has standing. A person's acts carry their exact words; a tool's acts (a
scanner, a test runner) carry the tool, its result and its report.

ROLES

  Writers: each signer has one writer, in the clone writ init made for it:
  the trusted agent that records a person's acts, or a tool's own job. Only
  a writer runs approve, ratify, release, set-aside and sync, and only in its
  own clone. writ recover is the person's, with a recovery key no agent
  holds.
  Readers: every other clone and agent. They run status, why, hash, check
  and verify, and nothing else.
  Keys: the person or the operator makes every key with writ keygen and
  lists it on the signer list. Never an agent: you never make, convert, move
  or list a key.
  A refused write is final. Never retry it from another clone, a worktree or
  a copy, or with other keys. Report the refusal to the person.

RECORDING A DECISION (a person's writer only)

  writ -C <writer clone> <verb> <kind>:<slug> \
    --words "<the person's exact words>" --source <scheme:path> --at <commit>

  Verb: approve a deliverable (a plan); ratify a decision or policy; release
  either, which ends every grant on it. Record only an act the person has
  already made.
  --words: the person's exact words, verbatim. Never a paraphrase, summary,
  translation or your own words.
  --source: where they said it, as a stable reference to a capture of those
  words, such as chat:2026-12-07-step-one-approval. writ verify --sources
  <dir> looks for the words in <dir>/<scheme>/<path>.
  --at: the corpus commit the person saw when they decided. Without it writ
  uses the forge's base branch tip, which may hold content they never saw.
  Approving content this signer already approved records nothing and exits 0.

RECORDING A TOOL'S RESULT (a tool's writer only)

  writ -C <tool's writer clone> ratify <kind>:<slug> \
    --result "<the tool's verdict, one line>" --report <file> \
    --source <scheme:path> --at <commit>

  Ratify only what the tool found, at the commit it checked, and release
  what it no longer vouches for. --result: the tool's own verdict, never
  yours. --report: the tool's full output; writ records its SHA-256.
  --source: where that output is kept. The tool's name and version are the
  writer's configuration (writ init --tool), never an argument.
  A tool's writer never takes --words; a person's never takes --result or
  --report.

SETTING ASIDE ONE OF THIS SIGNER'S OWN GRANTS

  writ -C <writer clone> set-aside <act id> \
    --words "<the person's exact words>" --source <scheme:path>

  Ends one grant this writer recorded, such as an approval recorded in
  error, and leaves every other grant on the entry standing; release ends
  them all. Record it only when the person has said, in their own words,
  that the grant should not stand: never to clear a failing gate, and never
  on your own judgement. A tool's writer gives --result and --report in
  place of --words. writ refuses a release, another signer's act and any
  file that fails verification: those need the recovery key, which only a
  person holds (writ recover set-aside). Never ask for it, look for it or
  run writ recover.

READING

  writ status [--at <commit>] [--signers <file> [--rules <file>]] [--json] \
      [--witness <file>]
      standing of every entry whose kind binds, plus anything an act names
  writ why <entry> [--at <commit>] [--signers <file> [--rules <file>]]
      every act on one entry, oldest first, with words and source, or a
      tool's result, report and source
  writ hash <entry> [--at <commit>]
      the entry's binding hash
  writ check <entry> [--by <principal>]... [<entry> ...] \
      --at <commit> --signers <file> [--rules <file>] [--witness <file>]
      the merge gate's question: is a grant in force for each entry as it is
      at this commit? --by after an entry: that signer's own grant must be in
      force on it. The first line of output says why.
  Files set aside are listed by status, why, check and verify, with the
  record that set each aside, and count for nothing.
  writ verify --signers <file> [--rules <file>] [--since <ledger tip>] \
      [--sources <dir>] \
      [--witness <file> [--update-witness] | --seed-witness <file>]
      for CI: every act well formed and signed by a listed signer, the
      history only adds; --since: still contains a tip verified before

  --witness: the gate's file witness, every file of the last ledger tip it
  accepted. A tip that lacks one or holds other bytes at one fails
  verification (exit 4). It is the gate's to keep, seed and update; never
  seed, update, edit or delete one to get past a refusal.

  --rules: the gate's signer rules, whose acts count on which kinds. Under
  them an act outside the gate's trust is left out and listed, and changes
  nothing; verify reports it as a problem. A key the signer list retires
  (retired="<file>") counts only for the records that file names; any
  other record it signs is left out the same way. So is a record from
  another ledger, whoever signed it: every record names the ledger it was
  recorded on, and counts on no other.
  Reader flags: --root <dir>, --branch writ, --remote origin, --ledger <rev>.
  A reader needs the ledger branch fetched:
    git fetch origin refs/heads/writ:refs/heads/writ

EXIT CODES

  0   ok. check: every entry granted, the gate passes. status: nothing
      granted was edited.
  10  check: a requirement not met (never approved or ratified, edited
      since, released, no such entry, or no grant by the signer --by names).
      Fail the gate; ask whoever vouches for that entry to vouch for it as
      it is now. Do not record an act they have not made.
  1   status: something granted was edited since its grant. Show the person
      which entries; they either re-approve or the edit is reverted.
  3   no ledger in this repository. Fetch the writ branch and run again. Never
      read it as empty or as a pass.
  4   the ledger fails verification (a malformed act, a bad or unlisted
      signature, a set-aside that breaks its rules, history that edits or
      removes an act, a rewind, a file the gate's witness lists that the tip
      lacks or changed, words not in their source, a tool's act read without
      --rules, every pin left out by the rules, a record a retired key's
      record set names that the ledger lacks, a ledger writ 0.2.0 made that
      no writer has sealed yet (no ledger record), a signature envelope that is
      malformed or names an algorithm this writ does not know, a record writ
      0.1 wrote; for verify, any record left out), or a write found it so. Stop and report it to the person,
      with the problem lines writ printed; trust no standing from this
      ledger. Do not set anything aside, delete, rewrite or force-push to
      make it pass: the person decides, and only their recovery key can set
      aside a broken or forged file.
  5   a write refused (outside the writer clone, an entry whose kind binds
      nothing, nothing in force to release, an act its signer rules would
      leave out or signed by a key its signer list retires, a writer key that
      cannot sign, an act not on the forge), or hash on an entry that binds
      nothing. Final: report it. Only an act not on the forge has a next
      step: run writ sync in the writer clone.
  2   error: bad usage, or writ could not read what it needed: a missing or
      unreadable file, a signer list writ refuses (an OpenSSH line, an
      unknown algorithm, an unretired key of a retired-only algorithm, an
      unclear retirement), a pinned binder that is missing or misbehaves, a
      gate's witness that is missing or malformed. Fix the command and run
      again; the inputs that are not yours to fix go to the person.
  An OpenSSH key or an OpenSSH signer list (an ssh-ed25519 line, a key
  from ssh-keygen) is from writ 0.1, which this writ does not read. Do not
  retry, convert it, or look for another key: tell the person, because the
  writer must be re-made with a key from writ keygen and the signer list
  rewritten, which are theirs to do.
  Any other code: no result. Treat it as a fail, never a pass.

IDS

  An entry is <kind>:<slug>, such as deliverable:feeder-step-one or
  decision:0001-notes-live-in-a-corpus. The kind is the entry's
  schema (<root>/_schema/<kind>.yaml); the slug is the id in the entry's
  frontmatter. A bare slug works when only one kind has it; name the kind
  anyway. Only a kind whose schema binds fields (a non-empty hash: list) can
  be granted.

NEVER

  - Write, edit or delete act files by hand.
  - Push to the writ branch, or force-push anything, other than through writ.
  - Edit a signer list, signer rules, a retired key's record set, a key or a
    writer clone's configuration from a task.
  - Run writ keygen, or make, convert or copy a key any other way. Keys are
    made by the person or operator, never by an agent.
  - Record words the person did not say, or an act they have not made.
  - Set anything aside without the person's own words for it, or run writ
    recover.
  - Record a tool's result the tool did not produce, or record through a
    writer that is not the signer's own.
  - Retry a refused write another way.
`

func (a *app) agent(args []string) error {
	if len(args) > 0 {
		return exit(ExitError, "usage: writ agent")
	}
	a.printf("%s", agentGuide)
	return nil
}
