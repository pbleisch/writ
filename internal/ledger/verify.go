package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/gitx"
)

// AppendOnly checks every commit of the ledger's history that is present
// against each of its parents: a commit may only add files. In a shallow clone
// it checks what history there is; the witness check is what covers a rewind
// across the shallow boundary.
func AppendOnly(r gitx.Repo, tip string) ([]Problem, error) {
	out, err := r.Run("rev-list", "--parents", tip)
	if err != nil {
		return nil, err
	}
	var problems []Problem
	for line := range strings.SplitSeq(out, "\n") {
		ids := strings.Fields(line)
		if len(ids) < 2 {
			continue
		}
		for _, parent := range ids[1:] {
			if !r.HasCommit(parent) {
				continue
			}
			ps, err := onlyAdds(r, parent, ids[0])
			if err != nil {
				return nil, err
			}
			problems = append(problems, ps...)
		}
	}
	return problems, nil
}

func onlyAdds(r gitx.Repo, from, to string) ([]Problem, error) {
	out, err := r.Run("diff-tree", "-r", "-z", "--no-renames", from, to)
	if err != nil {
		return nil, err
	}
	changes, err := gitx.ParseDiffTree(out)
	if err != nil {
		return nil, err
	}
	var problems []Problem
	for _, ch := range changes {
		if ch.Status != "A" {
			verb := map[string]string{"D": "removes", "M": "changes", "T": "changes the type of"}[ch.Status]
			if verb == "" {
				verb = "alters"
			}
			problems = append(problems, Problem{Path: ch.Path, Detail: fmt.Sprintf("commit %s %s it, and acts are only ever added", short(to), verb)})
		}
	}
	return problems, nil
}

// Witness checks a tip the reader verified before against the tip it reads
// now: the old tip must be present, be an ancestor of the new one, and every
// file it held must still be there unchanged. A value the ledger has held is
// never unreachable (kept decision 0054), kept by the reader instead of by a
// git setting.
func Witness(r gitx.Repo, since, tip string) ([]Problem, error) {
	full, err := r.Commit(since)
	if err != nil || !r.HasCommit(full) {
		return []Problem{{Detail: fmt.Sprintf("the witness %s is not in this repository, so a rewind cannot be ruled out; fetch the ledger's full history", since)}}, nil
	}
	ok, err := r.IsAncestor(full, tip)
	if err != nil {
		return nil, err
	}
	if !ok {
		return []Problem{{Detail: fmt.Sprintf("the ledger was rewound: its tip %s does not contain %s, which was verified before", short(tip), short(full))}}, nil
	}
	return onlyAdds(r, full, tip)
}

// Sourced is a record that cites a source: an act, or a set-aside.
type Sourced struct {
	Path   string
	Source string
	// Words are a person's words; a tool's record carries Report, the digest
	// of the file its source names, in their place.
	Words  string
	Tool   bool
	Report string
}

// SourcedActs lists acts for Words.
func SourcedActs(recs []act.Record) []Sourced {
	out := make([]Sourced, len(recs))
	for i, r := range recs {
		a := r.Act
		out[i] = Sourced{Path: a.Path(), Source: a.Source, Words: a.Words, Tool: a.IsTool(), Report: a.Report}
	}
	return out
}

// SourcedAsides lists set-asides for Words.
func SourcedAsides(recs []act.AsideRecord) []Sourced {
	out := make([]Sourced, len(recs))
	for i, r := range recs {
		a := r.Aside
		out[i] = Sourced{Path: a.Path(), Source: a.Source, Words: a.Words, Tool: a.IsTool(), Report: a.Report}
	}
	return out
}

// Words checks each record against the source it cites, in an export of
// captures. A source "scheme:path" is the file <dir>/scheme/path, and one
// with no scheme is <dir>/path. A person's words must appear in it verbatim up
// to whitespace: runs of spaces and line breaks match each other, because a
// captured answer may be wrapped. A tool's source is its report, and must hash
// to the digest the record carries.
func Words(dir string, recs []Sourced) []Problem {
	var problems []Problem
	for _, r := range recs {
		file, err := sourceFile(dir, r.Source)
		if err != nil {
			problems = append(problems, Problem{Path: r.Path, Detail: err.Error()})
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			problems = append(problems, Problem{Path: r.Path, Detail: fmt.Sprintf("source %s has no capture in %s", r.Source, dir)})
			continue
		}
		switch {
		case r.Tool:
			if got := Digest(data); got != r.Report {
				problems = append(problems, Problem{Path: r.Path, Detail: fmt.Sprintf("source %s hashes to %s, not its report %s", r.Source, got, r.Report)})
			}
		case !strings.Contains(squash(string(data)), squash(r.Words)):
			problems = append(problems, Problem{Path: r.Path, Detail: fmt.Sprintf("its words do not appear in source %s", r.Source)})
		}
	}
	return problems
}

// Digest is how a tool's act names its report: the SHA-256 of its bytes, as
// sha256sum prints it, prefixed sha256:.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func sourceFile(dir, source string) (string, error) {
	rel := source
	if scheme, rest, ok := strings.Cut(source, ":"); ok {
		rel = scheme + "/" + rest
	}
	for part := range strings.SplitSeq(rel, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("source %q does not name a file", source)
		}
	}
	return filepath.Join(dir, filepath.FromSlash(rel)), nil
}

func squash(s string) string {
	return strings.Join(strings.FieldsFunc(norm.NFC.String(s), unicode.IsSpace), " ")
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
