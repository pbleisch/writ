// Command writ-binder-files is a small example writ binder, files@1: every
// regular file in a commit is an entry, and its binding hash is the SHA-256
// of its bytes after a light normalization. Approve a plan file and any edit
// to it reads "edited since approval"; revert the edit and the approval is
// back.
//
// It is the worked example of the binder protocol (docs/design.md, "The
// binder contract"), written against git and the standard library alone so
// it reads without the rest of writ:
//
//	writ-binder-files describe
//	writ-binder-files list <git-dir> <commit>
//	writ-binder-files bind <git-dir> <commit> file:<path>
//
// Ids are file:<path>, the path relative to the repository root, such as
// file:docs/plans/search.md. A file whose path cannot be a writ id (it has
// whitespace, a control character or a backslash) is reported as a problem.
// So are symbolic links and submodules, which are not files.
//
// Normalization, so a file means the same on every platform: a file with a
// NUL byte is binary and hashed as it is; any other file loses a leading
// UTF-8 byte-order mark, and its CRLF and lone CR line endings become LF.
// For an LF file without a BOM the hash is exactly `sha256sum` of the file.
//
// Put it on PATH as writ-binder-files and pin it with
// `writ init ... --binder files@1`.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	name    = "files"
	version = 1
	prefix  = "file:"
)

// Exit codes the protocol defines.
const (
	exitOK      = 0
	exitFailed  = 1
	exitUsage   = 2
	exitNoEntry = 3
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	var err error
	switch {
	case len(args) == 1 && args[0] == "describe":
		err = emit(stdout, map[string]any{"binder": name, "version": version})
	case len(args) == 3 && args[0] == "list":
		err = list(stdout, args[1], args[2])
	case len(args) == 4 && args[0] == "bind":
		err = bind(stdout, args[1], args[2], args[3])
	default:
		_, _ = fmt.Fprintln(stderr, "usage: writ-binder-files describe | list <git-dir> <commit> | bind <git-dir> <commit> file:<path>")
		return exitUsage
	}
	if errors.Is(err, errNoEntry) {
		_, _ = fmt.Fprintln(stderr, "writ-binder-files: "+err.Error())
		return exitNoEntry
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "writ-binder-files: "+err.Error())
		return exitFailed
	}
	return exitOK
}

var errNoEntry = errors.New("no such entry")

// entry is one line of list's output, and bind's.
type entry struct {
	ID   string `json:"id"`
	Path string `json:"path"`
	Hash string `json:"hash"`
}

type problem struct {
	Problem string `json:"problem"`
	Detail  string `json:"detail"`
}

// file is one path in a commit's tree.
type file struct {
	mode, blob, path string
}

// list prints every file in the commit, in path order, then the paths that
// are not entries.
func list(w io.Writer, gitDir, commit string) error {
	files, err := lsTree(gitDir, commit, "")
	if err != nil {
		return err
	}
	var entries []file
	var problems []problem
	for _, f := range files {
		if why := notAnEntry(f); why != "" {
			problems = append(problems, problem{Problem: f.path, Detail: why})
			continue
		}
		entries = append(entries, f)
	}
	blobs := make([]string, len(entries))
	for i, f := range entries {
		blobs[i] = f.blob
	}
	data, err := catBlobs(gitDir, blobs)
	if err != nil {
		return err
	}
	for i, f := range entries {
		if err := emit(w, entry{ID: prefix + f.path, Path: f.path, Hash: hash(data[i])}); err != nil {
			return err
		}
	}
	for _, p := range problems {
		if err := emit(w, p); err != nil {
			return err
		}
	}
	return nil
}

// bind prints one file's entry, or reports that the commit has no such file.
func bind(w io.Writer, gitDir, commit, id string) error {
	path, ok := strings.CutPrefix(id, prefix)
	if !ok || path == "" {
		return fmt.Errorf("%w: %s is not file:<path>", errNoEntry, id)
	}
	files, err := lsTree(gitDir, commit, path)
	if err != nil {
		return err
	}
	for _, f := range files {
		if f.path != path || notAnEntry(f) != "" {
			continue
		}
		data, err := catBlobs(gitDir, []string{f.blob})
		if err != nil {
			return err
		}
		return emit(w, entry{ID: id, Path: path, Hash: hash(data[0])})
	}
	return fmt.Errorf("%w: no file %s at %s", errNoEntry, path, commit)
}

// notAnEntry says why a path in the tree is not an entry, or "".
func notAnEntry(f file) string {
	switch f.mode {
	case "100644", "100755":
	case "120000":
		return "a symbolic link, not a file"
	case "160000":
		return "a submodule, not a file"
	default:
		return "mode " + f.mode + " is not a file"
	}
	return usableID(prefix + f.path)
}

// usableID checks an id against writ's id syntax (docs/design.md, "Ids"):
// kind:slug, valid UTF-8, no whitespace, control characters or backslashes,
// and slug segments between slashes that are never empty, "." or "..". Paths
// git stores already meet the last rule.
func usableID(id string) string {
	if !utf8.ValidString(id) {
		return "its path is not valid UTF-8, so it cannot be a writ id"
	}
	if len(id) > 1024 {
		return "its path is too long to be a writ id"
	}
	for _, r := range id {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\\' {
			return "its path has whitespace, a control character or a backslash, so it cannot be a writ id"
		}
	}
	return ""
}

// hash is the binding hash: SHA-256 over the normalized bytes.
func hash(data []byte) string {
	sum := sha256.Sum256(normalize(data))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// normalize makes text mean the same bytes on every platform. Binary (any
// NUL byte) is left alone.
func normalize(data []byte) []byte {
	if bytes.IndexByte(data, 0) >= 0 {
		return data
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(data, []byte("\r"), []byte("\n"))
}

// lsTree lists the commit's tree, every file or just one path, reading the
// commit's objects and never a working tree.
func lsTree(gitDir, commit, path string) ([]file, error) {
	args := []string{"ls-tree", "-r", "-z", "--full-tree", commit}
	if path != "" {
		args = append(args, "--", path)
	}
	out, err := git(gitDir, nil, args...)
	if err != nil {
		return nil, err
	}
	var files []file
	for rec := range strings.SplitSeq(string(out), "\x00") {
		if rec == "" {
			continue
		}
		meta, p, ok := strings.Cut(rec, "\t")
		parts := strings.Fields(meta)
		if !ok || len(parts) != 3 {
			return nil, fmt.Errorf("git ls-tree printed %q", rec)
		}
		files = append(files, file{mode: parts[0], blob: parts[2], path: p})
	}
	return files, nil
}

// catBlobs reads blobs with one git cat-file process, in order.
func catBlobs(gitDir string, ids []string) ([][]byte, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	out, err := git(gitDir, []byte(strings.Join(ids, "\n")+"\n"), "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(bytes.NewReader(out))
	blobs := make([][]byte, len(ids))
	for i := range ids {
		header, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("git cat-file: %w", err)
		}
		f := strings.Fields(header)
		if len(f) != 3 || f[1] != "blob" {
			return nil, fmt.Errorf("git cat-file printed %q", strings.TrimSpace(header))
		}
		size, err := strconv.Atoi(f[2])
		if err != nil {
			return nil, fmt.Errorf("git cat-file printed %q", strings.TrimSpace(header))
		}
		data := make([]byte, size+1)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, fmt.Errorf("git cat-file: %w", err)
		}
		blobs[i] = data[:size]
	}
	return blobs, nil
}

func git(gitDir string, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"--git-dir", gitDir, "--literal-pathspecs"}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func emit(w io.Writer, v any) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(b.Bytes())
	return err
}
