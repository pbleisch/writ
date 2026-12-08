package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestDescribe(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"describe"}, &out, &errb); code != exitOK {
		t.Fatalf("describe exited %d: %s", code, errb.String())
	}
	if got, want := out.String(), `{"binder":"files","version":1}`+"\n"; got != want {
		t.Errorf("describe printed %q, want %q", got, want)
	}
	if code := run([]string{"lists"}, &out, &errb); code != exitUsage {
		t.Errorf("an unknown subcommand exited %d", code)
	}
}

// The hash of an LF file without a byte-order mark is sha256sum's; line
// endings and a BOM do not change it; binary is hashed as it is.
func TestNormalization(t *testing.T) {
	lf := hash([]byte("one\ntwo\n"))
	if lf != "sha256:c3f9c8c283a2b1f2f1896f27a01cbe3cddc0c9d93f752e4639035a0f5b36f6e8" {
		t.Errorf("the hash of an LF file is not its sha256: %s", lf)
	}
	for _, text := range []string{"one\r\ntwo\r\n", "one\rtwo\r", "\xef\xbb\xbfone\ntwo\n"} {
		if got := hash([]byte(text)); got != lf {
			t.Errorf("%q hashes to %s, not as its LF form", text, got)
		}
	}
	bin := []byte("a\x00\r\n")
	if string(normalize(bin)) != string(bin) {
		t.Error("binary was normalized")
	}
	if hash([]byte("one\ntwo\n ")) == lf {
		t.Error("trailing content did not change the hash")
	}
}

func TestOnlyUsablePathsAreEntries(t *testing.T) {
	for path, ok := range map[string]bool{
		"docs/plans/search.md": true,
		"README":               true,
		"has space.md":         false,
		"tab\there":            false,
		`back\slash`:           false,
		"bad\xffutf8":          false,
	} {
		why := notAnEntry(file{mode: "100644", path: path})
		if (why == "") != ok {
			t.Errorf("%q: entry %v, reason %q", path, why == "", why)
		}
	}
	if notAnEntry(file{mode: "120000", path: "link"}) == "" {
		t.Error("a symbolic link is an entry")
	}
	if !strings.Contains(notAnEntry(file{mode: "160000", path: "sub"}), "submodule") {
		t.Error("a submodule is not reported as one")
	}
}
