package rules

import (
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/act"
)

const gate = `# the merge gate's signer rules
kind     deliverable   trusted-agent
kind     scan          scanner
default  trusted-agent

tool     scanner
`

func mustParse(t *testing.T, text string) *Rules {
	t.Helper()
	r, err := Parse([]byte(text))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return r
}

// A kind's own line replaces default for it: the scanner signs scans and
// nothing else, and the owner's agent signs everything but scans.
func TestEachKeyVouchesOnlyForWhatItOwns(t *testing.T) {
	r := mustParse(t, gate)
	for _, tc := range []struct {
		principal, kind string
		want            bool
	}{
		{"trusted-agent", "deliverable", true},
		{"trusted-agent", "decision", true},
		{"trusted-agent", "scan", false},
		{"scanner", "scan", true},
		{"scanner", "deliverable", false},
		{"scanner", "decision", false},
		{"worker", "deliverable", false},
	} {
		if got := r.Allows(tc.principal, tc.kind); got != tc.want {
			t.Errorf("Allows(%s, %s) = %v, want %v", tc.principal, tc.kind, got, tc.want)
		}
	}
	if !r.IsTool("scanner") || r.IsTool("trusted-agent") {
		t.Error("IsTool does not follow the tool line")
	}
	if got := strings.Join(r.Principals(), " "); got != "scanner trusted-agent" {
		t.Errorf("Principals = %s", got)
	}

	noDefault := mustParse(t, "kind scan scanner\ntool scanner\n")
	if noDefault.Allows("scanner", "deliverable") || noDefault.Names("trusted-agent") {
		t.Error("without default, a kind no line names has a signer")
	}
}

// Admit counts a tool's act only from a declared tool, a person's act only
// from someone who is not one, and either only within its signer's kinds.
func TestAdmitKeepsToolsAndPeopleInTheirLanes(t *testing.T) {
	r := mustParse(t, gate)
	person := act.Act{Entry: "deliverable:search-v1", RecordedBy: "trusted-agent", By: "Alex", Words: "yes"}
	tool := act.Act{Entry: "scan:9f3c2e1", RecordedBy: "scanner", Tool: "trivy 0.58.1", Result: "clean"}
	if why := r.Admit(person); why != "" {
		t.Errorf("the owner's approval is left out: %s", why)
	}
	if why := r.Admit(tool); why != "" {
		t.Errorf("the scanner's ratification is left out: %s", why)
	}
	for name, tc := range map[string]struct {
		a    act.Act
		want string
	}{
		"the scanner approving a plan":          {func() act.Act { a := tool; a.Entry = "deliverable:search-v1"; return a }(), "do not let scanner sign deliverable"},
		"the owner's agent ratifying a scan":    {func() act.Act { a := person; a.Entry = "scan:9f3c2e1"; return a }(), "do not let trusted-agent sign scan"},
		"a wordless act from the owner's agent": {func() act.Act { a := tool; a.RecordedBy = "trusted-agent"; a.Entry = "deliverable:x"; return a }(), "do not declare trusted-agent a tool"},
		"a person's act from the scanner":       {func() act.Act { a := person; a.RecordedBy = "scanner"; a.Entry = "scan:x"; return a }(), "scanner is a tool"},
		"a principal the rules do not name":     {func() act.Act { a := person; a.RecordedBy = "worker"; return a }(), "give worker no kind"},
	} {
		if got := r.Admit(tc.a); !strings.Contains(got, tc.want) {
			t.Errorf("%s: Admit = %q, want it to say %q", name, got, tc.want)
		}
	}
	if why := r.AdmitPin(act.Pin{RecordedBy: "trusted-agent"}); why != "" {
		t.Errorf("the owner's agent cannot pin: %s", why)
	}
	if why := r.AdmitPin(act.Pin{RecordedBy: "scanner"}); !strings.Contains(why, "does not pin") {
		t.Errorf("a tool's pin counts: %q", why)
	}
	if why := r.AdmitPin(act.Pin{RecordedBy: "worker"}); why == "" {
		t.Error("a pin by a principal the rules do not name counts")
	}

	// A pin line names who may pin, kinds or none.
	deploy := mustParse(t, "kind scan scanner\ntool scanner\npin trusted-agent\n")
	if why := deploy.AdmitPin(act.Pin{RecordedBy: "trusted-agent"}); why != "" {
		t.Errorf("the pin line's principal cannot pin: %s", why)
	}
	if deploy.Names("trusted-agent") {
		t.Error("a principal on the pin line alone is given kinds to sign")
	}
	if got := strings.Join(deploy.Principals(), " "); got != "scanner trusted-agent" {
		t.Errorf("Principals leaves out the pinner: %s", got)
	}
	both := mustParse(t, gate+"pin trusted-agent\n")
	if why := both.AdmitPin(act.Pin{RecordedBy: "scanner"}); why == "" {
		t.Error("a tool not on the pin line pins")
	}
}

// Anything the rules do not say plainly is refused, not read as looser.
func TestRulesRefuseWhatTheyCannotSayPlainly(t *testing.T) {
	for name, text := range map[string]string{
		"an unknown keyword":       "allow scanner scan\n",
		"a kind named twice":       "kind scan scanner\nkind scan trusted-agent\n",
		"a second default":         "default trusted-agent\ndefault scanner\n",
		"a kind with no signer":    "kind scan\n",
		"a default with no signer": "default\n",
		"a kind with a colon":      "kind scan:x scanner\n",
		"a kind with a slash":      "kind a/b scanner\n",
		"a principal with a comma": "kind scan scanner,trusted-agent\n",
		"a principal pattern":      "kind scan scan*\n",
		"a tool with no kind":      "kind scan scanner\ntool scaner\n",
		"nothing at all":           "# only a comment\n",
		"only tools":               "tool scanner\n",
		"a second pin line":        "default trusted-agent\npin trusted-agent\npin scanner\n",
		"a pin line with no one":   "default trusted-agent\npin\n",
		"a tool that pins":         "kind scan scanner\ntool scanner\npin scanner\n",
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}
