package cli_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/cli"
	"github.com/pbleisch/writ/internal/sig"
)

// lab is a scratch world for one test: a corpus repository made from
// testdata/lab, a bare "forge" it is pushed to over file://, the owner's
// working clone, a writer clone made by writ init, and two ML-DSA-65 keys:
// the supervisor's, which is on the signer list, and a worker's, which is
// not.
type lab struct {
	t       *testing.T
	root    string
	forge   string // bare repository path
	url     string // file:// URL of the forge
	author  string // a clone where corpus edits are made and pushed
	writer  string // the writer clone
	key     string // the supervisor's signing key
	worker  string // a worker's key, not on the list
	signers string
}

const deliverable = "deliverable:lab-feeder-step-one"

func needTools(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

// isolate keeps the developer's git and ssh configuration out of the lab.
func isolate(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	for k, v := range map[string]string{
		"HOME":                home,
		"GIT_CONFIG_GLOBAL":   os.DevNull,
		"GIT_CONFIG_NOSYSTEM": "1",
		"GIT_CONFIG_COUNT":    "0",
		"GIT_AUTHOR_NAME":     "Lab Author",
		"GIT_AUTHOR_EMAIL":    "author@lab.invalid",
		"GIT_COMMITTER_NAME":  "Lab Author",
		"GIT_COMMITTER_EMAIL": "author@lab.invalid",
		"SSH_AUTH_SOCK":       "",
	} {
		t.Setenv(k, v)
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_") || k == "GIT_CONFIG_PARAMETERS" {
			t.Setenv(k, "")
			_ = os.Unsetenv(k)
		}
	}
}

// newLab builds the world and runs writ init. The forge has no branch
// protection: that is the forge's half of the fence (design check 2), which
// is set up on the real forge, not here.
func newLab(t *testing.T) *lab {
	t.Helper()
	return newLabWith(t)
}

// newLabWith is newLab with more flags for writ init, such as --binder.
func newLabWith(t *testing.T, initFlags ...string) *lab {
	t.Helper()
	needTools(t)
	isolate(t)
	root := t.TempDir()
	l := corpusAt(t, root, "lab")
	l.key = l.keygen("supervisor")
	l.worker = l.keygen("worker")
	l.signers = filepath.Join(root, "agent-home", "signers")
	l.write(l.signers, "trusted-agent "+l.pub(l.key)+"\n")
	l.mustWrit(root, l.initArgs(initFlags...)...)
	return l
}

// corpusAt makes a lab under root with no writer yet: the corpus repository,
// made from testdata/lab and committed with a message naming the lab, and a
// bare forge it is pushed to. Two labs' corpora hold the same files and never
// the same commit.
func corpusAt(t *testing.T, root, name string) *lab {
	t.Helper()
	l := &lab{t: t, root: root,
		forge:  filepath.Join(root, "forge.git"),
		author: filepath.Join(root, "author"),
		writer: filepath.Join(root, "agent-home", "ledgers", name),
	}
	l.url = "file://" + l.forge

	l.git(root, "init", "-q", "-b", "main", l.author)
	copyDir(t, filepath.Join("..", "..", "testdata", "lab", "docs"), filepath.Join(l.author, "docs"))
	l.git(l.author, "add", "-A")
	l.git(l.author, "commit", "-q", "-m", "the lab corpus: "+name)
	l.git(root, "init", "-q", "--bare", "-b", "main", l.forge)
	l.git(l.author, "remote", "add", "origin", l.url)
	l.git(l.author, "push", "-q", "origin", "main")
	return l
}

// initArgs are writ init's arguments for the lab's writer clone: its key,
// listed as trusted-agent, recording Alex's acts.
func (l *lab) initArgs(more ...string) []string {
	return append([]string{"init", "--corpus", l.url, "--dir", l.writer, "--key", l.key,
		"--as", "trusted-agent", "--by", "Alex", "--signers", l.signers}, more...)
}

// ledgerID is the id the lab's ledger record names, as a record forged for
// this ledger would name it.
func (l *lab) ledgerID() string {
	l.t.Helper()
	rec, err := act.ParseLedger(act.LedgerPath, l.fileOf(act.LedgerPath))
	if err != nil {
		l.t.Fatalf("the lab's ledger record: %v", err)
	}
	return rec.Ledger.ID
}

// another is a second ledger beside l's, as one trusted agent serving two
// repositories has: its own corpus repository and forge, holding the same lab
// corpus, and its own writer clone, which signs with l's key as the same
// principal on the same signer list.
func (l *lab) another(name string) *lab {
	l.t.Helper()
	root := filepath.Join(l.root, name)
	if err := os.MkdirAll(root, 0o755); err != nil {
		l.t.Fatal(err)
	}
	o := corpusAt(l.t, root, name)
	o.key, o.worker, o.signers = l.key, l.worker, l.signers
	o.mustWrit(o.root, o.initArgs()...)
	return o
}

// keygen makes a writer's key, as writ keygen --alg ml-dsa-65 does: a
// private key file and its .pub beside it. It returns the private key's path.
func (l *lab) keygen(name string) string {
	l.t.Helper()
	return l.keygenAlg(name, sig.MLDSA65)
}

// keygenAlg is keygen for a key of alg, such as a recovery key's
// slh-dsa-sha2-128s.
func (l *lab) keygenAlg(name string, alg sig.Algorithm) string {
	l.t.Helper()
	p := filepath.Join(l.root, "keys", name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		l.t.Fatal(err)
	}
	k, err := sig.GenerateKey(alg)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := sig.WritePrivateKeyFile(p, k); err != nil {
		l.t.Fatal(err)
	}
	if err := sig.WritePublicKeyFile(p+".pub", k.Public()); err != nil {
		l.t.Fatal(err)
	}
	return p
}

func (l *lab) pub(key string) string {
	b, err := os.ReadFile(key + ".pub")
	if err != nil {
		l.t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func (l *lab) write(path, content string) {
	l.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) git(dir string, args ...string) string {
	l.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		l.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, errb.String())
	}
	return strings.TrimSpace(out.String())
}

type result struct {
	code        int
	out, stderr string
}

func (r result) String() string {
	return "exit " + strconv.Itoa(r.code) + "\nstdout:\n" + r.out + "stderr:\n" + r.stderr
}

// writ runs writ in-process in dir.
func (l *lab) writ(dir string, args ...string) result {
	l.t.Helper()
	var out, errb bytes.Buffer
	code := cli.Run(append([]string{"-C", dir}, args...), &out, &errb)
	return result{code: code, out: out.String(), stderr: errb.String()}
}

func (l *lab) mustWrit(dir string, args ...string) result {
	l.t.Helper()
	r := l.writ(dir, args...)
	if r.code != 0 {
		l.t.Fatalf("writ %s: %s", strings.Join(args, " "), r)
	}
	return r
}

// expect runs writ and requires an exit code.
func (l *lab) expect(code int, dir string, args ...string) result {
	l.t.Helper()
	r := l.writ(dir, args...)
	if r.code != code {
		l.t.Fatalf("writ %s: want exit %d, got %s", strings.Join(args, " "), code, r)
	}
	return r
}

func (l *lab) approve(entry, words string) result {
	l.t.Helper()
	return l.mustWrit(l.writer, "approve", entry, "--words", words, "--source", "chat:"+strings.ReplaceAll(entry, ":", "-"))
}

// edit changes a file in the author clone, commits and pushes it, and returns
// the new commit.
func (l *lab) edit(path, old, new string) string {
	l.t.Helper()
	p := filepath.Join(l.author, filepath.FromSlash(path))
	b, err := os.ReadFile(p)
	if err != nil {
		l.t.Fatal(err)
	}
	if !strings.Contains(string(b), old) {
		l.t.Fatalf("%s does not contain %q", path, old)
	}
	l.write(p, strings.Replace(string(b), old, new, 1))
	l.git(l.author, "commit", "-q", "-am", "edit "+path)
	l.git(l.author, "push", "-q", "origin", "main")
	return l.git(l.author, "rev-parse", "HEAD")
}

// reader makes a fresh clone of the forge, as a worker or the gate would have.
func (l *lab) reader(name string) string {
	l.t.Helper()
	dir := filepath.Join(l.root, "readers", name)
	l.git(l.root, "clone", "-q", l.url, dir)
	return dir
}

func copyDir(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.Walk(from, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		target := filepath.Join(to, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}
