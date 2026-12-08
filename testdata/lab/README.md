# The lab corpus

An invented corpus for a small hobby project, a camera on a bird feeder, used
by writ's end-to-end tests. Five of its schemas (decision, desire, document,
fact and policy) are copied unchanged from kept's own corpus; two kinds,
thread and deliverable, are written for the lab in the same meta-schema. The
entries are invented: two decisions, one deliverable with checks that bind,
one document and one thread, with a frontmatter link from each of a decision
and the thread to an entry that does not exist.

The end-to-end tests commit this tree into a scratch repository, push it to a
local `file://` remote, and run writ against it.

`../../internal/canonical/testdata/golden/lab.status.json` holds the binding
hashes kept computed over this tree; writ must compute the same ones.
