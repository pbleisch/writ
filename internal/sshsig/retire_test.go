package sshsig

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"golang.org/x/crypto/ssh"
)

const (
	recA = "acts/2026/" + "aa" + "00000000000000000000000000000000000000000000000000000000000000"
	recB = "pins/" + "bb" + "00000000000000000000000000000000000000000000000000000000000000"
)

// A retired line is read with the record set the file beside the list names,
// and the key stays listed: whether a record counts is the reader's question,
// answered from the set.
func TestARetiredLineReadsItsRecordSet(t *testing.T) {
	needKeygen(t)
	dir := t.TempDir()
	k1 := keygen(t, dir, "k1", "-t", "ed25519")
	k2 := keygen(t, dir, "k2", "-t", "ed25519")
	set := "# the records k1 signed\n\n" + recB + ".json\n" + recA + ".json\n"
	if err := os.WriteFile(filepath.Join(dir, "k1.records"), []byte(set), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "allowed_signers")
	list := "trusted-agent " + pub(t, k2) + "\n" +
		`trusted-agent namespaces="writ-act@v1",writ-retired="k1.records" ` + pub(t, k1) + "\n"
	if err := os.WriteFile(file, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSigners(file)
	if err != nil {
		t.Fatal(err)
	}
	k1pub, k2pub := parsePub(t, k1), parsePub(t, k2)
	r := s.Retired(k1pub)
	if r == nil {
		t.Fatal("k1 is not retired")
	}
	if r.File != "k1.records" || !slices.Equal(r.Paths, []string{recA + ".json", recB + ".json"}) {
		t.Errorf("record set %s holds %v", r.File, r.Paths)
	}
	if !r.Holds(recA+".json") || r.Holds("acts/2026/"+strings.Repeat("cc", 32)+".json") {
		t.Error("Holds does not answer from the set")
	}
	if s.Retired(k2pub) != nil {
		t.Error("k2 is retired")
	}
	if got := s.Retirements(); len(got) != 1 || got[0] != r {
		t.Errorf("Retirements = %v", got)
	}
	if !s.Lists(k1pub, "trusted-agent") || !s.Lists(k2pub, "trusted-agent") {
		t.Error("a retired key is no longer listed")
	}

	// ssh-keygen refuses the option, so the list is writ's dialect: a reader
	// that does not know it gives no answer rather than counting k1 in full.
	armored, err := Sign(k1, ns, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if keygenVerify(t, file, "trusted-agent", ns, armored, []byte("m")) {
		t.Error("ssh-keygen accepted a retired line")
	}
}

// A retirement that is not clear is refused, never read as something looser.
func TestUnclearRetirementsAreRefused(t *testing.T) {
	needKeygen(t)
	dir := t.TempDir()
	k1 := pub(t, keygen(t, dir, "k1", "-t", "ed25519"))
	k2 := pub(t, keygen(t, dir, "k2", "-t", "ed25519"))
	files := fstest.MapFS{
		"k1.records":    {Data: []byte(recA + ".json\n")},
		"other.records": {Data: []byte("")},
		"spaced":        {Data: []byte("acts/2026/a b.json\n")},
		"escapes":       {Data: []byte("../acts/x.json\n")},
		"twice":         {Data: []byte(recA + ".json\n" + recA + ".json\n")},
	}
	for _, c := range []struct{ name, list, want string }{
		{"a set that is not there", `a writ-retired="missing.records" ` + k1, "record set"},
		{"a path out of the directory", `a writ-retired="../k1.records" ` + k1, "does not name a file beside"},
		{"an absolute path", `a writ-retired="/etc/k1.records" ` + k1, "does not name a file beside"},
		{"no file", `a writ-retired="" ` + k1, "does not name a file beside"},
		{"retired on one line, listed on another", "a writ-retired=\"k1.records\" " + k1 + "\nb " + k1, "retired on every line"},
		{"two sets for one key", "a writ-retired=\"k1.records\" " + k1 + "\nb writ-retired=\"other.records\" " + k1, "different record sets"},
		{"a path with a space", `a writ-retired="spaced" ` + k1, "not a ledger path"},
		{"a path that escapes", `a writ-retired="escapes" ` + k1, "not a ledger path"},
		{"a path listed twice", `a writ-retired="twice" ` + k1, "again"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseSignersIn([]byte(c.list+"\n"+"c "+k2+"\n"), files)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want it to say %q", err, c.want)
			}
		})
	}
	if _, err := ParseSigners([]byte(`a writ-retired="k1.records" ` + k1 + "\n")); err == nil || !strings.Contains(err.Error(), "no directory") {
		t.Errorf("a retired line read with no directory: %v", err)
	}
	// The same key retired on two lines with one set is one retirement.
	s, err := ParseSignersIn([]byte("a writ-retired=\"k1.records\" "+k1+"\nb writ-retired=\"k1.records\" "+k1+"\n"), files)
	if err != nil || len(s.Retirements()) != 1 {
		t.Errorf("one key retired on two lines: %v, %d retirements", err, len(s.Retirements()))
	}
}

// The lines retire-key prints retire the key when the list uses them: the
// same principals and namespaces, and the record set beside the list.
func TestRetiredLinesRetireTheKey(t *testing.T) {
	needKeygen(t)
	dir := t.TempDir()
	k1 := keygen(t, dir, "k1", "-t", "ed25519")
	k2 := keygen(t, dir, "k2", "-t", "ed25519")
	before, err := ParseSigners([]byte(`trusted-agent,deployer namespaces="writ-act@v1" ` + pub(t, k1) + "\nscanner " + pub(t, k2) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	lines := before.RetiredLines(parsePub(t, k1), "k1.records")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], `trusted-agent,deployer namespaces="writ-act@v1",writ-retired="k1.records" ssh-ed25519 `) {
		t.Fatalf("RetiredLines = %q", lines)
	}
	set := FormatRecordSet([]string{"made here"}, []string{recB + ".json", recA + ".json"})
	if !strings.HasPrefix(string(set), "# made here\n"+recA) {
		t.Errorf("FormatRecordSet = %q", set)
	}
	after, err := ParseSignersIn([]byte(lines[0]+"\nscanner "+pub(t, k2)+"\n"), fstest.MapFS{"k1.records": {Data: set}})
	if err != nil {
		t.Fatal(err)
	}
	r := after.Retired(parsePub(t, k1))
	if r == nil || len(r.Paths) != 2 || !after.Lists(parsePub(t, k1), "deployer") {
		t.Errorf("the printed line does not retire the key: %+v", r)
	}
}

func parsePub(t *testing.T, key string) ssh.PublicKey {
	t.Helper()
	k, err := PublicKeyOf(key)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
