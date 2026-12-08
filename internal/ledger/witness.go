package ledger

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pbleisch/writ/internal/gitx"
)

// FileWitness is what a gate last accepted: the blob at every path of a ledger
// tip. A tip that lacks any of those paths, or holds other bytes at one, is
// refused; files the tip adds are not. It needs only the tip's tree, so a gate
// with a depth 1 fetch can tell a rewind from a fresh ledger, which the commit
// witness of verify --since cannot.
//
// On disk it is one "<blob> <path>" line per file, sorted by path. The gate
// keeps it where only the gate writes it.
type FileWitness map[string]string

var blobID = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// ReadFileWitness reads a witness file. A file that is missing, unreadable,
// empty or malformed is an error, never an empty witness: a witness is only
// started deliberately (see SeedFileWitness).
func ReadFileWitness(path string) (FileWitness, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	w, err := ParseFileWitness(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return w, nil
}

// ParseFileWitness parses a witness. It must name at least one file, end with
// a line break (a cut-short write does not), and name each path once.
func ParseFileWitness(data []byte) (FileWitness, error) {
	if len(data) == 0 {
		return nil, errors.New("the witness is empty; a witness accepted a tip, and every tip has files")
	}
	text, ok := strings.CutSuffix(string(data), "\n")
	if !ok {
		return nil, errors.New("the witness does not end with a line break, so it may be cut short")
	}
	w := FileWitness{}
	for i, line := range strings.Split(text, "\n") {
		blob, path, ok := strings.Cut(line, " ")
		if !ok || !blobID.MatchString(blob) || path == "" || strings.ContainsAny(path, "\r\x00") {
			return nil, fmt.Errorf("line %d is not \"<blob> <path>\": %q", i+1, line)
		}
		if _, dup := w[path]; dup {
			return nil, fmt.Errorf("line %d names %s a second time", i+1, path)
		}
		w[path] = blob
	}
	return w, nil
}

// WitnessOf is the witness of a tip's files.
func WitnessOf(files []gitx.TreeFile) FileWitness {
	w := FileWitness{}
	for _, f := range files {
		w[f.Path] = f.Blob
	}
	return w
}

// Bytes renders the witness as it is kept on disk.
func (w FileWitness) Bytes() []byte {
	paths := make([]string, 0, len(w))
	for p := range w {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	var b strings.Builder
	for _, p := range paths {
		b.WriteString(w[p] + " " + p + "\n")
	}
	return []byte(b.String())
}

// Check finds every file the witness holds that the tip lacks or holds other
// bytes at. Files the tip adds pass.
func (w FileWitness) Check(files []gitx.TreeFile) []Problem {
	tip := WitnessOf(files)
	paths := make([]string, 0, len(w))
	for p := range w {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	var problems []Problem
	for _, p := range paths {
		switch got, ok := tip[p]; {
		case !ok:
			problems = append(problems, Problem{Path: p, Detail: "the file witness holds it and the ledger tip lacks it: the ledger lost a file this gate accepted"})
		case got != w[p]:
			problems = append(problems, Problem{Path: p, Detail: fmt.Sprintf("the ledger tip holds blob %s here, and the file witness accepted blob %s: the file changed after this gate accepted it", short(got), short(w[p]))})
		}
	}
	return problems
}

// UpdateFileWitness replaces the witness file at path, which must exist, with
// w. The caller has checked the tip against the old witness, so w holds every
// file it held.
func UpdateFileWitness(path string, w FileWitness) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	return writeFileWitness(path, w)
}

// SeedFileWitness starts a witness at path from w. It refuses a path that
// already exists: starting over is a deliberate step, taken by removing the
// old witness first.
func SeedFileWitness(path string, w FileWitness) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists; a witness is seeded once. To start over from a tip you trust, remove it first", path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return writeFileWitness(path, w)
}

// writeFileWitness writes the witness beside path and renames it into place,
// so a reader never sees half of one.
func writeFileWitness(path string, w FileWitness) error {
	if len(w) == 0 {
		return errors.New("the ledger tip holds no files to witness")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".writ-witness-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(w.Bytes()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
