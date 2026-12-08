package cli_test

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/cli"
)

// writ agent runs anywhere, with no repository, and its exit-code section
// names every code writ returns.
func TestAgentGuide(t *testing.T) {
	var out, errb bytes.Buffer
	if code := cli.Run([]string{"-C", t.TempDir(), "agent"}, &out, &errb); code != cli.ExitOK {
		t.Fatalf("writ agent exited %d: %s", code, errb.String())
	}
	guide := out.String()
	_, section, ok := strings.Cut(guide, "\nEXIT CODES\n")
	if !ok {
		t.Fatalf("no EXIT CODES section:\n%s", guide)
	}
	section, _, _ = strings.Cut(section, "\nIDS\n")
	for _, code := range []int{cli.ExitOK, cli.ExitRevised, cli.ExitError, cli.ExitNoLedger, cli.ExitInvalid, cli.ExitRefused, cli.ExitNotGranted} {
		if !regexp.MustCompile(fmt.Sprintf(`(?m)^  %d +\S`, code)).MatchString(section) {
			t.Errorf("the exit-code section does not explain %d:\n%s", code, section)
		}
	}
	for _, s := range []string{"--words", "--source", "--at", "kind>:<slug>", "NEVER", "--result", "--report", "--rules", "--by", "set-aside", "recover", "keygen"} {
		if !strings.Contains(guide, s) {
			t.Errorf("the guide does not mention %s", s)
		}
	}

	out.Reset()
	if code := cli.Run([]string{"agent", "extra"}, &out, &errb); code != cli.ExitError {
		t.Errorf("writ agent with an argument exited %d, want %d", code, cli.ExitError)
	}
	out.Reset()
	cli.Run([]string{"help"}, &out, &errb)
	if !strings.Contains(out.String(), "  agent ") {
		t.Errorf("the usage screen does not point to writ agent:\n%s", out.String())
	}
}
