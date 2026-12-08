# Golden binding hashes from kept

Every `*.status.json` here is the output of `kept status --json --corpus <dir>`
from kept built at commit `29d819c` (`go build ./cmd/kept`), run over the
corpus directory of the same name. `TestWritAgreesWithKept` loads each corpus
with writ and requires, for every entry kept listed, the same binding hash, or
a refusal where kept found nothing to bind. It also requires that writ reads
exactly the entries kept read.

- `kept-fixture/` and `kept-fixture.status.json` are kept's own test fixture
  (`internal/corpus/testdata/corpus`) and kept's own golden
  (`cmd/kept/testdata/status.json`), copied unchanged.
- `kept-docs/` is kept's own corpus at `29d819c` (its `docs/_schema` and every
  entry file), and `kept-docs.status.json` is `kept status --all --json` over a
  clone of kept with its ledger ref. For the 116 entries kept's ledger has
  ratified, `granted_hash` is the hash kept recorded at ratification, and writ
  must compute exactly that. Entries only the ledger names (a retired decision
  whose file is gone) are left out, and so are the records' names and times.
- `vectors/` is written for writ: every value type the YAML decoder yields,
  CRLF, a byte-order mark, NFD and NFC spellings of one word, escaped carriage
  returns, folded and literal scalars, absent against empty, the hash list as a
  set, sections (declared, undeclared, missing, empty, ambiguous, fenced),
  authored links from frontmatter and prose (including a target claimed by
  frontmatter before prose names it), `hash: []`, and a kind with no schema.
  `vectors/scalar/` holds one entry per YAML scalar whose type readers
  disagree on (dates, `yes`/`on`, `1e3`, `0o17`, `012`, `1_000`, `.inf`, `~`),
  so the decoder's typing is pinned by digest as well as by
  `internal/corpus/typing_test.go`.
- `lab.status.json` is over `testdata/lab/docs` at the repository root, the
  invented corpus the end-to-end tests use.

To regenerate, rebuild kept at the commit named above and rerun the command for
each corpus. A change to any hash here is a change to
`norm:1` and must not happen without a new norm version.
