package ledger

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/gitx"
)

// ConfigPath is where a writer clone keeps its configuration, relative to its
// git directory. It is never committed and never in a working tree, so the
// corpus repository carries nothing of writ's.
const ConfigPath = "writ/config.json"

// Config is a writer clone's configuration, written by writ init.
type Config struct {
	Version int `json:"version"`
	// Corpus is the corpus repository's URL, which must stay the remote's URL.
	Corpus string `json:"corpus"`
	// Clone is the writer clone's git directory, absolute and resolved. writ
	// records nowhere else.
	Clone  string `json:"clone"`
	Remote string `json:"remote"`
	Branch string `json:"branch"`
	// Base is the corpus branch whose forge tip an act is computed at by
	// default.
	Base string `json:"base"`
	// Root is the corpus root inside the repository (often "docs").
	Root string `json:"root"`
	// Key is the signing key: a private key file, or a public key whose
	// private half an agent holds.
	Key string `json:"key"`
	// As is the principal acts are recorded by, and the name the key is listed
	// under on signer lists.
	As string `json:"as"`
	// By is the person whose acts these are. It is configured once and never
	// guessed. A tool's writer has none.
	By string `json:"by"`
	// Tool, in place of By, makes this a tool's writer: the tool's name and
	// version, recorded on every act it makes. It too is configured, never an
	// argument an act varies.
	Tool string `json:"tool,omitempty"`
	// Signers, when set, is a signer list every act this writer makes must
	// pass before it is committed.
	Signers string `json:"signers,omitempty"`
	// Rules, when set, are signer rules every act this writer makes must pass
	// too, and the rules it reads the ledger by.
	Rules string `json:"rules,omitempty"`
}

// RefusedError is a write writ will not make here.
type RefusedError struct{ Why string }

func (e *RefusedError) Error() string { return e.Why }

func refused(format string, args ...any) error {
	return &RefusedError{Why: fmt.Sprintf(format, args...)}
}

// ConflictError is a ledger writ cannot reconcile without losing or rewriting
// an act.
type ConflictError struct{ Why string }

func (e *ConflictError) Error() string { return e.Why }

// EditedError is a forge tip whose commits this clone lacks change or remove
// a record: sync will not adopt it. Problems name each path and the commit
// that does it.
type EditedError struct {
	Tip      string
	Problems []Problem
}

func (e *EditedError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "refusing the forge's ledger: a commit this clone lacks changes or removes a record; this clone stays at %s", short(e.Tip))
	for _, p := range e.Problems {
		b.WriteString("\n  ")
		b.WriteString(p.String())
	}
	return b.String()
}

// LoadConfig reads the writer configuration of the repository r is in. It
// returns nil and no error when there is none.
func LoadConfig(r gitx.Repo) (*Config, error) {
	common, err := r.CommonDir()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(common, filepath.FromSlash(ConfigPath)))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", ConfigPath, err)
	}
	if c.Version != 1 {
		return nil, fmt.Errorf("%s: version %d is not one this writ reads", ConfigPath, c.Version)
	}
	return &c, nil
}

// Save writes the configuration into the clone's git directory.
func (c *Config) Save() error {
	p := filepath.Join(c.Clone, filepath.FromSlash(ConfigPath))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(data, '\n'), 0o600)
}

// Writer records acts from the one clone configured for it.
type Writer struct {
	Repo gitx.Repo
	Cfg  *Config
}

// OpenWriter opens the writer clone r is in, refusing anywhere else. This is a
// guard rail: the fence is the forge's push allowlist.
func OpenWriter(r gitx.Repo) (*Writer, error) {
	cfg, err := LoadConfig(r)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, refused("refusing to record: this repository is not a writer clone (no %s). Acts are recorded only from the clone writ init made", ConfigPath)
	}
	common, err := r.CommonDir()
	if err != nil {
		return nil, err
	}
	gitDir, err := r.GitDir()
	if err != nil {
		return nil, err
	}
	if gitDir != common {
		return nil, refused("refusing to record: this is a linked worktree of %s, not the writer clone itself", common)
	}
	if common != cfg.Clone {
		return nil, refused("refusing to record: this repository's git directory is %s and the writer clone is %s", common, cfg.Clone)
	}
	url, err := r.Run("remote", "get-url", cfg.Remote)
	if err != nil {
		return nil, err
	}
	if url != cfg.Corpus {
		return nil, refused("refusing to record: remote %s is %s, and this writer was made for %s", cfg.Remote, url, cfg.Corpus)
	}
	w := &Writer{Repo: r, Cfg: cfg}
	w.Repo.Env = append(w.Repo.Env, identity(cfg.As)...)
	return w, nil
}

// identity is the author and committer of ledger commits: the recording
// principal, never whoever the clone's git config names.
func identity(as string) []string {
	email := as + "@writ.invalid"
	return []string{
		"GIT_AUTHOR_NAME=" + as, "GIT_AUTHOR_EMAIL=" + email,
		"GIT_COMMITTER_NAME=" + as, "GIT_COMMITTER_EMAIL=" + email,
	}
}

func (w *Writer) localRef() string { return "refs/heads/" + w.Cfg.Branch }
func (w *Writer) trackingRef() string {
	return "refs/remotes/" + w.Cfg.Remote + "/" + w.Cfg.Branch
}

// Fetch brings the remote's branches, the ledger branch included, into their
// remote-tracking refs, and drops the tracking ref of a branch the remote no
// longer has, so a ledger the forge lost is never taken for one it holds. It
// never writes a local branch.
func (w *Writer) Fetch() error {
	_, err := w.Repo.Run("fetch", "--quiet", "--prune", w.Cfg.Remote,
		"+refs/heads/*:refs/remotes/"+w.Cfg.Remote+"/*")
	return err
}

// Local returns the local ledger tip.
func (w *Writer) Local() (string, error) { return w.Repo.RefCommit(w.localRef()) }

// Append commits one act onto the local ledger branch. It returns false when
// the very same act file is already there.
func (w *Writer) Append(rec act.Record) (bool, error) {
	return w.appendFile(rec.Act.Path(), rec.File(), message(rec))
}

// AppendPin commits one pin onto the local ledger branch.
func (w *Writer) AppendPin(rec act.PinRecord) (bool, error) {
	msg := fmt.Sprintf("pin binder %s\n\npin %s\nrecorded by %s\n", rec.Pin.Binder, rec.ID(), rec.Pin.RecordedBy)
	return w.appendFile(rec.Pin.Path(), rec.File(), msg)
}

// AppendAside commits one set-aside onto the local ledger branch.
func (w *Writer) AppendAside(rec act.AsideRecord) (bool, error) {
	a := rec.Aside
	msg := fmt.Sprintf("set aside %s\n\naside %s, authority %s\nby %s, recorded by %s\nsource %s\n",
		a.Target, rec.ID(), a.Authority, a.Who(), a.RecordedBy, a.Source)
	return w.appendFile(a.Path(), rec.File(), msg)
}

// File reads one file of a ledger tip: nil and no error when the tip has no
// such path.
func File(r gitx.Repo, tip, path string) ([]byte, error) {
	files, err := r.LsTree(tip)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if f.Path == path {
			blobs, err := r.ReadBlobs([]string{f.Blob})
			if err != nil {
				return nil, err
			}
			if blobs[f.Blob] == nil {
				return []byte{}, nil
			}
			return blobs[f.Blob], nil
		}
	}
	return nil, nil
}

func (w *Writer) appendFile(path string, data []byte, msg string) (bool, error) {
	tip, err := w.Local()
	if err != nil {
		return false, err
	}
	if tip == "" {
		return false, fmt.Errorf("the writer clone has no %s branch; run writ sync", w.Cfg.Branch)
	}
	blob, err := w.Repo.RunInput(data, "hash-object", "-w", "--stdin")
	if err != nil {
		return false, err
	}
	have, err := w.treeFiles(tip)
	if err != nil {
		return false, err
	}
	if existing, ok := have[path]; ok {
		if existing == blob {
			return false, nil
		}
		return false, &ConflictError{Why: fmt.Sprintf("%s is already on the ledger with different bytes", path)}
	}
	commit, err := w.commit(tip, nil, map[string]string{path: blob}, msg)
	if err != nil {
		return false, err
	}
	if _, err := w.Repo.Run("update-ref", w.localRef(), commit, tip); err != nil {
		return false, err
	}
	return true, nil
}

func message(rec act.Record) string {
	a := rec.Act
	return fmt.Sprintf("%s %s\n\nact %s\nby %s, recorded by %s\nsource %s\n", a.Kind, a.Entry, rec.ID(), a.Who(), a.RecordedBy, a.Source)
}

// treeFiles lists a commit's files, path to blob.
func (w *Writer) treeFiles(commit string) (map[string]string, error) {
	files, err := w.Repo.LsTree(commit)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(files))
	for _, f := range files {
		out[f.Path] = f.Blob
	}
	return out, nil
}

// commit writes a commit whose tree is base's tree plus add, with base and
// extra as parents. base "" makes a root commit.
func (w *Writer) commit(base string, extra []string, add map[string]string, msg string) (string, error) {
	dir, err := os.MkdirTemp("", "writ-index-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	env := []string{"GIT_INDEX_FILE=" + filepath.Join(dir, "index")}

	if base != "" {
		if _, err := w.Repo.RunEnv(env, nil, "read-tree", base); err != nil {
			return "", err
		}
	} else if _, err := w.Repo.RunEnv(env, nil, "read-tree", "--empty"); err != nil {
		return "", err
	}
	var info strings.Builder
	for p, blob := range add {
		fmt.Fprintf(&info, "100644 %s\t%s\n", blob, p)
	}
	if _, err := w.Repo.RunEnv(env, []byte(info.String()), "update-index", "--add", "--index-info"); err != nil {
		return "", err
	}
	tree, err := w.Repo.RunEnv(env, nil, "write-tree")
	if err != nil {
		return "", err
	}
	args := []string{"commit-tree", tree, "-F", "-"}
	if base != "" {
		args = append(args, "-p", base)
	}
	for _, p := range extra {
		args = append(args, "-p", p)
	}
	return w.Repo.RunInput([]byte(msg), args...)
}

// SyncResult says what a sync did.
type SyncResult struct {
	Tip string
	// Pushed is set when the forge took new commits.
	Pushed bool
	// Replayed counts unpublished local act commits re-created on the forge's
	// tip after a lost push.
	Replayed int
	// United is set when the forge had lost commits this clone had published,
	// and they were united back. That is a rewind of the forge, and the caller
	// should say so loudly.
	United bool
	// Rewound is set when the forge's tip no longer contains the tip this
	// clone last fetched: someone moved the ledger backwards or sideways.
	Rewound bool
	// Lost is set when the forge no longer has the ledger branch at all,
	// though this clone had fetched it. The push re-publishes it.
	Lost bool
}

// maxAttempts bounds how often a lost push is retried. Each signer has one
// writer and they rarely record in the same moment, so one retry is the
// ordinary worst case.
const maxAttempts = 5

// Sync fetches, reconciles the local ledger with the forge's, and pushes
// until the forge holds every act this clone holds.
//
// A lost push re-creates this clone's unpublished act commits on the forge's
// new tip, which is safe because they are its own and nobody has them yet. If
// the forge lacks commits this clone had published, both tips have published
// acts and their union is committed. The union cannot lose an act, because
// acts never share a path; two files at one path with different bytes are
// refused instead.
func (w *Writer) Sync() (SyncResult, error) {
	var res SyncResult
	for range maxAttempts {
		before, err := w.Repo.RefCommit(w.trackingRef())
		if err != nil {
			return res, err
		}
		if err := w.Fetch(); err != nil {
			return res, err
		}
		if before != "" {
			after, err := w.Repo.RefCommit(w.trackingRef())
			if err != nil {
				return res, err
			}
			res.Lost = res.Lost || after == ""
		}
		if err := w.reconcile(before, &res); err != nil {
			return res, err
		}
		local, err := w.Local()
		if err != nil {
			return res, err
		}
		res.Tip = local
		remote, err := w.Repo.RefCommit(w.trackingRef())
		if err != nil {
			return res, err
		}
		if local == remote {
			return res, nil
		}
		retry, err := w.push()
		if err != nil {
			return res, err
		}
		if !retry {
			res.Pushed = true
			return res, nil
		}
	}
	return res, fmt.Errorf("the forge refused the ledger push %d times as out of date; another writer is racing this one", maxAttempts)
}

// push pushes the local ledger branch, without force. It returns retry when the
// forge refused because it moved, which a fetch and reconcile answer.
func (w *Writer) push() (retry bool, err error) {
	res, err := w.Repo.Push(w.Cfg.Remote, w.localRef()+":refs/heads/"+w.Cfg.Branch)
	if err != nil {
		return false, err
	}
	switch {
	case res.OK:
		return false, nil
	case res.Stale:
		return true, nil
	default:
		return false, fmt.Errorf("the forge refused the ledger push: %s", res.Reason)
	}
}

func (w *Writer) reconcile(before string, res *SyncResult) error {
	local, err := w.Local()
	if err != nil {
		return err
	}
	remote, err := w.Repo.RefCommit(w.trackingRef())
	if err != nil {
		return err
	}
	switch {
	case remote == "" || local == remote:
		return nil
	case local == "":
		_, err := w.Repo.Run("update-ref", w.localRef(), remote, "")
		return err
	}
	if before != "" && before != remote {
		if ok, err := w.Repo.IsAncestor(before, remote); err != nil {
			return err
		} else if !ok {
			res.Rewound = true
		}
	}
	if ok, err := w.Repo.IsAncestor(remote, local); err != nil || ok {
		return err
	}
	// Every way on from here takes the forge's commits into this clone's
	// branch, so none may change or remove a record.
	if err := w.onlyAddsSince(local, remote); err != nil {
		return err
	}
	if ok, err := w.Repo.IsAncestor(local, remote); err != nil {
		return err
	} else if ok {
		_, err := w.Repo.Run("update-ref", w.localRef(), remote, local)
		return err
	}

	// Diverged. Which of this clone's commits did the forge once have?
	unpublished, err := w.revList(local, "^"+remote)
	if err != nil {
		return err
	}
	lost := 0
	if before != "" && before != remote {
		published, err := w.revList(local, "^"+remote, "^"+before)
		if err != nil {
			return err
		}
		lost = len(unpublished) - len(published)
	}

	var next string
	if lost == 0 {
		next, err = w.replay(remote, unpublished)
		res.Replayed += len(unpublished)
	} else {
		next, err = w.unite(local, remote)
		res.United = true
	}
	if err != nil {
		return err
	}
	_, err = w.Repo.Run("update-ref", w.localRef(), next, local)
	return err
}

// onlyAddsSince refuses the forge's tip when a commit it has and this clone
// lacks changes or removes a record, against any of its parents. A change to
// any other file is left to the reader's verification, as before.
func (w *Writer) onlyAddsSince(local, remote string) error {
	out, err := w.Repo.Run("rev-list", "--reverse", "--topo-order", "--parents", remote, "^"+local)
	if err != nil {
		return err
	}
	var problems []Problem
	for line := range strings.SplitSeq(out, "\n") {
		ids := strings.Fields(line)
		for _, parent := range ids[min(1, len(ids)):] {
			ps, err := onlyAdds(w.Repo, parent, ids[0])
			if err != nil {
				return err
			}
			for _, p := range ps {
				if IsRecordPath(p.Path) {
					problems = append(problems, p)
				}
			}
		}
	}
	if len(problems) > 0 {
		return &EditedError{Tip: local, Problems: problems}
	}
	return nil
}

func (w *Writer) revList(args ...string) ([]string, error) {
	out, err := w.Repo.Run(append([]string{"rev-list", "--reverse", "--topo-order"}, args...)...)
	if err != nil || out == "" {
		return nil, err
	}
	return strings.Split(out, "\n"), nil
}

// replay re-creates each unpublished commit's added act files on onto, one
// commit each, skipping files the forge already has.
func (w *Writer) replay(onto string, commits []string) (string, error) {
	cur := onto
	have, err := w.treeFiles(onto)
	if err != nil {
		return "", err
	}
	for _, c := range commits {
		added, err := w.added(c)
		if err != nil {
			return "", err
		}
		add := map[string]string{}
		for p, blob := range added {
			if existing, ok := have[p]; ok {
				if existing != blob {
					return "", &ConflictError{Why: fmt.Sprintf("%s is on the forge and in an unpublished commit with different bytes", p)}
				}
				continue
			}
			add[p] = blob
			have[p] = blob
		}
		if len(add) == 0 {
			continue
		}
		msg, err := w.Repo.Run("log", "-1", "--format=%B", c)
		if err != nil {
			return "", err
		}
		if cur, err = w.commit(cur, nil, add, msg+"\n"); err != nil {
			return "", err
		}
	}
	return cur, nil
}

// added returns the files a commit adds against its first parent, refusing a
// commit that changes or removes anything: acts are never edited.
func (w *Writer) added(c string) (map[string]string, error) {
	parent, err := w.Repo.Run("rev-parse", "--verify", "--quiet", c+"^1")
	if err != nil {
		parent = ""
	}
	args := []string{"diff-tree", "-r", "-z", "--no-renames", "--no-commit-id"}
	if parent == "" {
		args = append(args, "--root", c)
	} else {
		args = append(args, parent, c)
	}
	out, err := w.Repo.Run(args...)
	if err != nil {
		return nil, err
	}
	changes, err := gitx.ParseDiffTree(out)
	if err != nil {
		return nil, err
	}
	add := map[string]string{}
	for _, ch := range changes {
		if ch.Status != "A" {
			return nil, &ConflictError{Why: fmt.Sprintf("commit %s does not only add acts: %s %s", c[:12], ch.Status, ch.Path)}
		}
		add[ch.Path] = ch.Blob
	}
	return add, nil
}

// unite commits the union of two ledger tips, with both as parents.
func (w *Writer) unite(local, remote string) (string, error) {
	mine, err := w.treeFiles(local)
	if err != nil {
		return "", err
	}
	theirs, err := w.treeFiles(remote)
	if err != nil {
		return "", err
	}
	add := map[string]string{}
	for p, blob := range mine {
		if other, ok := theirs[p]; ok {
			if other != blob {
				return "", &ConflictError{Why: fmt.Sprintf("%s differs between this clone and the forge", p)}
			}
			continue
		}
		add[p] = blob
	}
	return w.commit(remote, []string{local}, add,
		"unite the ledger with acts the forge lost\n\nThe forge's tip did not contain acts this clone had published.\n")
}
