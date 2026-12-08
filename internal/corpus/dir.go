package corpus

import (
	"io/fs"
	"os"
	"path/filepath"
)

// DirSource reads a directory on disk as a Source. Only regular files are
// listed. Writ reads corpora at a commit; this exists for tests and for
// comparing against kept, which reads directories.
type DirSource struct {
	Dir string
}

// Files lists every regular file under the directory, slash-separated.
func (d DirSource) Files() []string {
	var out []string
	_ = filepath.WalkDir(d.Dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(d.Dir, p)
		if err == nil {
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	return out
}

// Read returns one file's bytes.
func (d DirSource) Read(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(d.Dir, filepath.FromSlash(name)))
}
