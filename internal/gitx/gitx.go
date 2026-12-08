// Package gitx runs git for writ. Everything writ reads, it reads from objects
// at a commit, never from a working tree, so CI and the gate judge exactly the
// bytes that would land.
package gitx

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Repo is a git repository writ runs commands in.
type Repo struct {
	Dir string
	// Env is added to every command's environment.
	Env []string
}

// Error is a git command that failed.
type Error struct {
	Args   []string
	Stderr string
	Code   int
}

func (e *Error) Error() string {
	msg := strings.TrimSpace(e.Stderr)
	if msg == "" {
		msg = fmt.Sprintf("exit %d", e.Code)
	}
	return fmt.Sprintf("git %s: %s", strings.Join(e.Args, " "), msg)
}

func (r Repo) cmd(args ...string) *exec.Cmd {
	c := exec.Command("git", append([]string{"-C", r.Dir}, args...)...)
	c.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	c.Env = append(c.Env, r.Env...)
	return c
}

// Run runs git and returns its standard output with the final newline removed.
func (r Repo) Run(args ...string) (string, error) {
	return r.RunInput(nil, args...)
}

// RunInput runs git with stdin.
func (r Repo) RunInput(stdin []byte, args ...string) (string, error) {
	c := r.cmd(args...)
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		code := -1
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			code = ee.ExitCode()
		}
		return "", &Error{Args: args, Stderr: errb.String(), Code: code}
	}
	return strings.TrimSuffix(out.String(), "\n"), nil
}

// RunEnv runs git with extra environment for this command only.
func (r Repo) RunEnv(env []string, stdin []byte, args ...string) (string, error) {
	r2 := r
	r2.Env = append(append([]string{}, r.Env...), env...)
	return r2.RunInput(stdin, args...)
}

// Commit resolves a revision to a full commit id.
func (r Repo) Commit(rev string) (string, error) {
	return r.Run("rev-parse", "--verify", "--quiet", "--end-of-options", rev+"^{commit}")
}

// RefCommit resolves a full ref name, or returns "" when it does not exist.
func (r Repo) RefCommit(ref string) (string, error) {
	out, err := r.Run("for-each-ref", "--format=%(objectname)", ref)
	if err != nil {
		return "", err
	}
	if out == "" {
		return "", nil
	}
	return r.Commit(ref)
}

// HasCommit reports whether a commit object is present.
func (r Repo) HasCommit(id string) bool {
	_, err := r.Run("cat-file", "-e", id+"^{commit}")
	return err == nil
}

// IsAncestor reports whether a is an ancestor of b (or equal to it).
func (r Repo) IsAncestor(a, b string) (bool, error) {
	_, err := r.Run("merge-base", "--is-ancestor", a, b)
	if err == nil {
		return true, nil
	}
	var ge *Error
	if errors.As(err, &ge) && ge.Code == 1 {
		return false, nil
	}
	return false, err
}

// CommonDir is the absolute, symlink-resolved common git directory.
func (r Repo) CommonDir() (string, error) {
	out, err := r.Run("rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(out)
}

// GitDir is the absolute, symlink-resolved git directory of this worktree.
func (r Repo) GitDir() (string, error) {
	out, err := r.Run("rev-parse", "--path-format=absolute", "--git-dir")
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(out)
}

// TreeFile is one blob in a tree.
type TreeFile struct {
	Mode string
	Blob string
	Path string
}

// LsTree lists every file under a commit's tree, recursively.
func (r Repo) LsTree(commit string) ([]TreeFile, error) {
	out, err := r.Run("ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		return nil, err
	}
	var files []TreeFile
	for rec := range strings.SplitSeq(out, "\x00") {
		if rec == "" {
			continue
		}
		meta, p, ok := strings.Cut(rec, "\t")
		if !ok {
			return nil, fmt.Errorf("ls-tree: unreadable line %q", rec)
		}
		parts := strings.Fields(meta)
		if len(parts) != 3 {
			return nil, fmt.Errorf("ls-tree: unreadable line %q", rec)
		}
		files = append(files, TreeFile{Mode: parts[0], Blob: parts[2], Path: p})
	}
	return files, nil
}

// ReadBlobs reads many blobs with one cat-file process.
func (r Repo) ReadBlobs(ids []string) (map[string][]byte, error) {
	out := map[string][]byte{}
	if len(ids) == 0 {
		return out, nil
	}
	c := r.cmd("cat-file", "--batch")
	var req bytes.Buffer
	for _, id := range ids {
		req.WriteString(id)
		req.WriteByte('\n')
	}
	c.Stdin = &req
	var errb bytes.Buffer
	c.Stderr = &errb
	stdout, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	br := bufio.NewReader(stdout)
	var readErr error
	for _, id := range ids {
		header, err := br.ReadString('\n')
		if err != nil {
			readErr = fmt.Errorf("cat-file: %w", err)
			break
		}
		f := strings.Fields(header)
		if len(f) != 3 {
			readErr = fmt.Errorf("cat-file: %s", strings.TrimSpace(header))
			break
		}
		size, err := strconv.Atoi(f[2])
		if err != nil {
			readErr = fmt.Errorf("cat-file: %s", strings.TrimSpace(header))
			break
		}
		data := make([]byte, size+1)
		if _, err := io.ReadFull(br, data); err != nil {
			readErr = fmt.Errorf("cat-file: %w", err)
			break
		}
		out[id] = data[:size]
	}
	_, _ = io.Copy(io.Discard, br)
	if err := c.Wait(); err != nil && readErr == nil {
		readErr = fmt.Errorf("cat-file: %s", strings.TrimSpace(errb.String()))
	}
	return out, readErr
}

// TreeSource is a commit's tree as a corpus source. Regular files only:
// symlinks and submodules are not entries.
type TreeSource struct {
	repo  Repo
	files map[string]string // path -> blob
	cache map[string][]byte
}

// NewTreeSource lists a commit's tree and reads every blob under prefix at
// once.
func NewTreeSource(r Repo, commit, prefix string) (*TreeSource, error) {
	all, err := r.LsTree(commit)
	if err != nil {
		return nil, err
	}
	t := &TreeSource{repo: r, files: map[string]string{}}
	var ids []string
	for _, f := range all {
		if f.Mode != "100644" && f.Mode != "100755" {
			continue
		}
		if prefix != "" && !strings.HasPrefix(f.Path, prefix+"/") {
			continue
		}
		t.files[f.Path] = f.Blob
		ids = append(ids, f.Blob)
	}
	t.cache, err = r.ReadBlobs(ids)
	if err != nil {
		return nil, err
	}
	return t, nil
}

// Files lists the regular files.
func (t *TreeSource) Files() []string {
	out := make([]string, 0, len(t.files))
	for p := range t.files {
		out = append(out, p)
	}
	return out
}

// Read returns one file's bytes.
func (t *TreeSource) Read(name string) ([]byte, error) {
	blob, ok := t.files[name]
	if !ok {
		return nil, fmt.Errorf("%s: not in the tree", name)
	}
	return t.cache[blob], nil
}
