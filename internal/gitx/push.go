package gitx

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// PushResult is what the remote said about one pushed ref.
type PushResult struct {
	OK bool
	// Stale is a refusal because the remote moved (non-fast-forward, fetch
	// first, stale info). A fetch answers it.
	Stale bool
	// Reason is the remote's words for any other refusal, such as a protected
	// branch.
	Reason string
}

// Push pushes one refspec, without force, and reads the result from porcelain
// output. A refusal is a result; only failing to talk to the remote is an
// error.
func (r Repo) Push(remote, refspec string) (PushResult, error) {
	c := r.cmd("push", "--porcelain", remote, refspec)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	runErr := c.Run()

	for line := range strings.SplitSeq(out.String(), "\n") {
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) != 3 || len(parts[0]) != 1 {
			continue
		}
		flag, summary := parts[0], parts[2]
		switch flag {
		case " ", "*", "=", "+":
			return PushResult{OK: true}, nil
		case "!":
			stale := strings.Contains(summary, "non-fast-forward") ||
				strings.Contains(summary, "fetch first") ||
				strings.Contains(summary, "stale info")
			reason := summary
			if msg := strings.TrimSpace(errb.String()); msg != "" {
				reason += ": " + msg
			}
			return PushResult{Stale: stale, Reason: reason}, nil
		}
	}
	if runErr != nil {
		code := -1
		if ee, ok := errors.AsType[*exec.ExitError](runErr); ok {
			code = ee.ExitCode()
		}
		return PushResult{}, &Error{Args: []string{"push", remote, refspec}, Stderr: errb.String(), Code: code}
	}
	return PushResult{}, fmt.Errorf("git push %s %s: no result for the ref", remote, refspec)
}

// Change is one line of diff-tree output.
type Change struct {
	Status string
	Blob   string
	Path   string
}

// ParseDiffTree reads `git diff-tree -r -z` raw output.
func ParseDiffTree(out string) ([]Change, error) {
	var changes []Change
	fields := strings.Split(out, "\x00")
	for i := 0; i < len(fields); i++ {
		meta := strings.TrimPrefix(fields[i], "\n")
		if meta == "" {
			continue
		}
		if !strings.HasPrefix(meta, ":") || i+1 >= len(fields) {
			return nil, fmt.Errorf("diff-tree: unreadable record %q", meta)
		}
		parts := strings.Fields(meta[1:])
		if len(parts) != 5 {
			return nil, fmt.Errorf("diff-tree: unreadable record %q", meta)
		}
		i++
		changes = append(changes, Change{Status: parts[4][:1], Blob: parts[3], Path: fields[i]})
	}
	return changes, nil
}
