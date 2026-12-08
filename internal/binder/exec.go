package binder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pbleisch/writ/internal/ids"
)

// Timeout bounds one call to an external binder. Nothing external is
// unbounded: a binder that hangs is an error, not a wait.
const Timeout = 10 * time.Minute

// Exec is an external binder: an executable that speaks the protocol.
type Exec struct {
	// Path is the executable.
	Path string
	// Dir is the directory it runs in. Empty runs it in a fresh, empty
	// directory, so nothing it reads by a relative path is a working tree.
	Dir string
}

// Describe runs describe.
func (e *Exec) Describe() (ids.Binder, error) {
	out, err := e.run("describe")
	if err != nil {
		return ids.Binder{}, err
	}
	return DecodeDescribe(out)
}

// List runs list.
func (e *Exec) List(gitDir, commit string) (*Listing, error) {
	out, err := e.run("list", gitDir, commit)
	if err != nil {
		return nil, err
	}
	return DecodeListing(out)
}

// ListRaw runs list and returns its output as printed, for the conformance
// test's byte-for-byte comparison.
func (e *Exec) ListRaw(gitDir, commit string) ([]byte, error) {
	return e.run("list", gitDir, commit)
}

// Bind runs bind.
func (e *Exec) Bind(gitDir, commit, id string) (*Item, error) {
	out, err := e.run("bind", gitDir, commit, id)
	var ee *ExitError
	if errors.As(err, &ee) && ee.Code == ExitNoEntry && ee.Args[0] == "bind" {
		return nil, &NoEntryError{ID: id}
	}
	if err != nil {
		return nil, err
	}
	return DecodeItem(out)
}

// ExitError is a binder that exited with neither an answer nor "no such
// entry".
type ExitError struct {
	Path   string
	Args   []string
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	why := strings.TrimSpace(e.Stderr)
	if why == "" {
		why = fmt.Sprintf("exit %d", e.Code)
	} else {
		why = fmt.Sprintf("exit %d: %s", e.Code, why)
	}
	return fmt.Sprintf("%s %s: %s", filepath.Base(e.Path), e.Args[0], why)
}

// gitEnv are variables that would point git at a working tree or an index;
// a binder is told the git directory and nothing else.
var gitEnv = []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_PREFIX", "GIT_NAMESPACE"}

func (e *Exec) run(args ...string) ([]byte, error) {
	dir := e.Dir
	if dir == "" {
		tmp, err := os.MkdirTemp("", "writ-binder-")
		if err != nil {
			return nil, err
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		dir = tmp
	}
	ctx, cancel := context.WithTimeout(context.Background(), Timeout)
	defer cancel()
	c := exec.CommandContext(ctx, e.Path, args...)
	c.Dir = dir
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(gitEnv, k) {
			c.Env = append(c.Env, kv)
		}
	}
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s %s: no answer in %s", filepath.Base(e.Path), args[0], Timeout)
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, &ExitError{Path: e.Path, Args: args, Code: ee.ExitCode(), Stderr: errb.String()}
		}
		return nil, fmt.Errorf("%s %s: %w", filepath.Base(e.Path), args[0], err)
	}
	return out.Bytes(), nil
}
