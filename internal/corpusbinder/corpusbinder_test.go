package corpusbinder

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/binder"
	"github.com/pbleisch/writ/internal/ids"
)

// commitDir commits a directory's files as the whole tree of a new
// repository's only commit, under prefix, and returns the git directory and
// the commit.
func commitDir(t *testing.T, dir, prefix string) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		target := filepath.Join(repo, prefix, rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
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
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "core.autocrlf=false", "-c", "commit.gpgSign=false",
			"-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@t.invalid"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "corpus")
	return filepath.Join(repo, ".git"), git("rev-parse", "HEAD")
}

// corpus@1 through the binder seam, reading a git commit, agrees with kept
// exactly as the direct computation does (canonical.TestWritAgreesWithKept):
// the same entries, the same hashes, kept's 116 granted hashes among them,
// and a reason where kept found nothing to bind.
func TestTheCorpusBinderReproducesKept(t *testing.T) {
	golden := filepath.Join("..", "canonical", "testdata", "golden")
	for _, tc := range []struct{ name, dir, status, prefix string }{
		{"kept's own fixture", filepath.Join(golden, "kept-fixture"), filepath.Join(golden, "kept-fixture.status.json"), ""},
		{"writ's vectors", filepath.Join(golden, "vectors"), filepath.Join(golden, "vectors.status.json"), ""},
		{"the lab corpus, found under docs/", filepath.Join("..", "..", "testdata", "lab", "docs"), filepath.Join(golden, "lab.status.json"), "docs"},
		{"kept's own corpus", filepath.Join(golden, "kept-docs"), filepath.Join(golden, "kept-docs.status.json"), "docs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(tc.status)
			if err != nil {
				t.Fatal(err)
			}
			var want struct {
				Artifacts []struct {
					ID       string `json:"id"`
					Standing struct {
						Hash        string `json:"hash"`
						GrantedHash string `json:"granted_hash"`
					} `json:"standing"`
				} `json:"artifacts"`
			}
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatal(err)
			}
			gitDir, commit := commitDir(t, tc.dir, tc.prefix)
			b := &Binder{}
			l, err := b.List(gitDir, commit)
			if err != nil {
				t.Fatal(err)
			}
			if errs := binder.CheckListing(l); len(errs) > 0 {
				t.Fatalf("corpus@1 breaks the binder contract: %v", errs)
			}
			if len(l.Items) != len(want.Artifacts) {
				t.Fatalf("the binder lists %d entries and kept read %d", len(l.Items), len(want.Artifacts))
			}
			granted := 0
			for _, a := range want.Artifacts {
				it, ok := l.Get(a.ID)
				if !ok {
					t.Errorf("%s: kept read it and the binder does not list it", a.ID)
					continue
				}
				if it.Hash != a.Standing.Hash {
					t.Errorf("%s: kept says %q and the binder says %q (%s)", a.ID, a.Standing.Hash, it.Hash, it.Unbindable)
				}
				if a.Standing.Hash == "" && it.Unbindable == "" {
					t.Errorf("%s: no hash and no reason", a.ID)
				}
				if g := a.Standing.GrantedHash; g != "" {
					granted++
					if it.Hash != g {
						t.Errorf("%s: kept's ledger granted %s and the binder says %s", a.ID, g, it.Hash)
					}
				}
				bound, err := b.Bind(gitDir, commit, a.ID)
				if err != nil || *bound != *it {
					t.Errorf("%s: bind says %+v (%v) and list says %+v", a.ID, bound, err, it)
				}
			}
			t.Logf("%d entries, %d against a hash kept's ledger granted", len(l.Items), granted)
			if tc.name == "kept's own corpus" && granted != 116 {
				t.Errorf("%d granted hashes compared, and kept's ledger granted 116", granted)
			}
		})
	}
}

func TestTheCorpusBinderAnswersTheProtocol(t *testing.T) {
	gitDir, commit := commitDir(t, filepath.Join("..", "..", "testdata", "lab", "docs"), "docs")
	b := &Binder{}
	if id, _ := b.Describe(); id != ids.Corpus {
		t.Errorf("describe = %s", id)
	}
	if _, err := b.Bind(gitDir, commit, "deliverable:no-such-thing"); !errors.Is(err, binder.ErrNoEntry) {
		t.Errorf("bind of a missing entry = %v", err)
	}
	// Bind takes an exact id; a bare slug is writ's lookup, over list.
	if _, err := b.Bind(gitDir, commit, "lab-feeder-step-one"); !errors.Is(err, binder.ErrNoEntry) {
		t.Errorf("bind of a bare slug = %v", err)
	}
	it, err := b.Bind(gitDir, commit, "thread:feeder-demoable")
	if err != nil || it.Bound() || !strings.Contains(it.Unbindable, "hash: []") {
		t.Errorf("a kind that binds nothing: %+v, %v", it, err)
	}
	if _, err := (&Binder{Root: "elsewhere"}).List(gitDir, commit); err == nil {
		t.Error("a root that does not exist was read")
	}
}
