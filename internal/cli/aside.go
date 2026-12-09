package cli

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/pbleisch/writ/internal/act"
	"github.com/pbleisch/writ/internal/gitx"
	"github.com/pbleisch/writ/internal/ledger"
	"github.com/pbleisch/writ/internal/sig"
)

// setAsideOwn records a signer's set-aside of one of its own counted grants: a
// narrower release, which ends that grant and leaves every other grant on the
// entry standing. It is the person's act like any other, with their words, or
// a tool's, with its result and report.
func (a *app) setAsideOwn(args []string) error {
	var words, source, result, report string
	fs := newFlags("set-aside", a)
	fs.StringVar(&words, "words", "", "the person's exact words")
	fs.StringVar(&source, "source", "", "where those words were said, or where a tool's report is kept")
	fs.StringVar(&result, "result", "", "a tool's writer: the tool's verdict, one line")
	fs.StringVar(&report, "report", "", "a tool's writer: the file holding the tool's full output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	usage := "usage: writ set-aside <act id or path> --words \"<exact words>\" --source <ref>\n" +
		"  a tool's writer: writ set-aside <act id or path> --result \"<one line>\" --report <file> --source <ref>"
	if len(pos) != 1 || source == "" || (words == "" && result == "" && report == "") {
		return exit(ExitError, "%s", usage)
	}
	w, err := ledger.OpenWriter(a.repo)
	if err != nil {
		return err
	}
	tool := w.Cfg.Tool != ""
	switch {
	case !tool && (result != "" || report != ""):
		return exit(ExitError, "--result and --report are a tool's; this writer records %s's acts, which carry their --words", w.Cfg.By)
	case tool && words != "":
		return exit(ExitError, "--words are a person's; this writer records the acts of tool %s, which carry its --result", w.Cfg.Tool)
	case !tool && words == "", tool && (result == "" || report == ""):
		return exit(ExitError, "%s", usage)
	}
	var digest string
	if tool {
		data, err := os.ReadFile(report)
		if err != nil {
			return exit(ExitError, "--report: %v", err)
		}
		digest = ledger.Digest(data)
	}
	trust, err := w.Cfg.Trust()
	if err != nil {
		return exit(ExitError, "%v", err)
	}
	pre, err := w.Sync()
	if err != nil {
		return exit(syncExit(err), "refusing to set aside: the ledger could not be brought in step with the forge: %v", err)
	}
	a.reportSync(pre)
	raw, err := ledger.Read(w.Repo, ledger.Ref{Name: w.Cfg.Branch, Tip: pre.Tip})
	if err != nil {
		return err
	}
	before := raw.Clone()
	before.Admit(trust)
	if len(before.Problems) > 0 {
		return exit(ExitInvalid, "refusing to record onto a ledger that fails verification: %s. "+
			"A file that fails verification is set aside only with the recovery key (writ recover set-aside)", before.Problems[0])
	}
	path, data, err := locate(w.Repo, pre.Tip, pos[0])
	if err != nil {
		return err
	}
	what, _ := act.Describe(path, data)
	if done := alreadySetAside(before, path); done != "" {
		a.printf("%s is already set aside by %s; nothing recorded\n", path, done)
		return nil
	}
	i := slices.IndexFunc(before.Records, func(r act.Record) bool { return r.Act.Path() == path })
	recovery := "; only the recovery key sets that aside (writ recover set-aside)"
	switch {
	case i < 0:
		return exit(ExitRefused, "refusing to set aside %s (%s): it is not an act this writer counts%s", path, what, recovery)
	case before.Records[i].Act.Kind != act.Grant:
		return exit(ExitRefused, "refusing to set aside %s (%s): it is a release%s", path, what, recovery)
	case before.Records[i].Act.RecordedBy != w.Cfg.As:
		return exit(ExitRefused, "refusing to set aside %s (%s): it is another signer's act, and this writer records %s's%s", path, what, w.Cfg.As, recovery)
	}
	target := before.Records[i].Act

	at, _ := ledger.Stamp(now(), nil)
	s := act.Aside{V: act.AsideVersion, Ledger: before.ID(), Authority: act.Own, Target: path, TargetSHA256: act.FileSHA256(data),
		At: at, By: w.Cfg.By, RecordedBy: w.Cfg.As, Words: words, Source: source}
	if tool {
		s.By, s.Words, s.Tool, s.Result, s.Report = "", "", w.Cfg.Tool, result, digest
	}
	if err := s.Validate(); err != nil {
		return exit(ExitRefused, "refusing to set aside: %v", err)
	}
	k, err := w.Cfg.SigningKey()
	if err != nil {
		return exit(ExitRefused, "refusing to set aside: %v", err)
	}
	rec, err := signAside(k, s)
	if err != nil {
		return exit(ExitRefused, "refusing to set aside: %v", err)
	}
	after, err := admitWith(raw, rec, data, trust, before)
	if err != nil {
		return err
	}
	tip, err := a.publishAside(w, rec)
	if err != nil {
		return err
	}
	standing := "no other act on " + target.Entry + " counts"
	if n := len(after.For(target.Entry)); n > 0 {
		standing = fmt.Sprintf("%d other act%s on %s still count%s", n, plural(n, "", "s"), target.Entry, plural(n, "s", ""))
	}
	a.printf("set aside %s: %s (%s)\nset-aside %s, published to %s/%s at %s\n",
		path, what, standing, rec.ID(), w.Cfg.Remote, w.Cfg.Branch, short(tip))
	return nil
}

// recoverSetAside runs the recovery key's one command: setting aside any file on the
// ledger but a counted pin or a counted set-aside, through the writer clone,
// which holds the branch's push key. The recovery key is given here, never
// configured, so the writer's own key never gains its power.
func (a *app) recoverSetAside(args []string) error {
	if len(args) == 0 || args[0] != "set-aside" {
		return exit(ExitError, "usage: writ recover set-aside <path or id> --key <recovery key> --by <person> --words \"<exact words>\" --source <ref> [--as <principal>]")
	}
	var key, as, by, words, source string
	fs := newFlags("recover set-aside", a)
	fs.StringVar(&key, "key", "", "the recovery key's private key file, from writ keygen")
	fs.StringVar(&as, "as", "", "the principal the recovery key is listed under (default: the one the signer list names for it)")
	fs.StringVar(&by, "by", "", "the person deciding the recovery")
	fs.StringVar(&words, "words", "", "their exact words")
	fs.StringVar(&source, "source", "", "where those words were said, such as an incident reference")
	pos, err := parse(fs, args[1:])
	if err != nil {
		return err
	}
	if len(pos) != 1 || key == "" || by == "" || words == "" || source == "" {
		return exit(ExitError, "usage: writ recover set-aside <path or id> --key <recovery key> --by <person> --words \"<exact words>\" --source <ref> [--as <principal>]")
	}
	w, err := ledger.OpenWriter(a.repo)
	if err != nil {
		return err
	}
	trust, err := w.Cfg.Trust()
	if err != nil {
		return exit(ExitError, "%v", err)
	}
	if trust.Signers == nil {
		return exit(ExitRefused, "refusing to recover: this writer clone has no signer list, so it cannot tell a recovery key from any other; re-run writ init with --signers")
	}
	recoveryKey, err := ledger.SigningKey(key)
	if err != nil {
		return exit(ExitError, "--key: %v", err)
	}
	pub := recoveryKey.Public()
	listed := trust.Signers.ExplicitPrincipals(pub, act.RecoverNamespace)
	switch {
	case len(listed) == 0:
		return exit(ExitRefused, "refusing to recover: key %s is not a recovery key on %s; a recovery key's line names the namespace itself: <principal> namespaces=\"%s\" <key>",
			pub.Fingerprint(), w.Cfg.Signers, act.RecoverNamespace)
	case as != "" && !slices.Contains(listed, as):
		return exit(ExitRefused, "refusing to recover: %s lists key %s as a recovery key for %s, not for %s", w.Cfg.Signers, pub.Fingerprint(), strings.Join(listed, ", "), as)
	case as == "" && len(listed) > 1:
		return exit(ExitError, "%s lists key %s as a recovery key for %s; name one with --as", w.Cfg.Signers, pub.Fingerprint(), strings.Join(listed, ", "))
	case as == "":
		as = listed[0]
	}

	pre, err := w.Sync()
	if err != nil {
		return exit(syncExit(err), "refusing to recover: the ledger could not be brought in step with the forge: %v", err)
	}
	a.reportSync(pre)
	raw, err := ledger.Read(w.Repo, ledger.Ref{Name: w.Cfg.Branch, Tip: pre.Tip})
	if err != nil {
		return err
	}
	before := raw.Clone()
	before.Admit(trust)
	if before.ID() == "" {
		// A set-aside names its ledger, and nothing here says which that is.
		for _, p := range before.Problems {
			if p.Path == act.LedgerPath {
				return exit(ExitRefused, "refusing to recover: the ledger record does not count here, so a set-aside could not name its ledger: %s", p)
			}
		}
	}
	path, data, err := locate(w.Repo, pre.Tip, pos[0])
	if err != nil {
		return err
	}
	what, _ := act.Describe(path, data)
	if done := alreadySetAside(before, path); done != "" {
		a.printf("%s is already set aside by %s; nothing recorded\n", path, done)
		return nil
	}

	at, _ := ledger.Stamp(now(), nil)
	s := act.Aside{V: act.AsideVersion, Ledger: before.ID(), Authority: act.Recovery, Target: path, TargetSHA256: act.FileSHA256(data),
		At: at, By: by, RecordedBy: as, Words: words, Source: source}
	if err := s.Validate(); err != nil {
		return exit(ExitRefused, "refusing to recover: %v", err)
	}
	rec, err := signAside(recoveryKey, s)
	if err != nil {
		return exit(ExitRefused, "refusing to recover: %v", err)
	}
	after, err := admitWith(raw, rec, data, trust, before)
	if err != nil {
		return err
	}
	tip, err := a.publishAside(w, rec)
	if err != nil {
		return err
	}
	was := "it was " + setAsideWas(after, path)
	a.printf("set aside %s: %s (%s)\nset-aside %s, published to %s/%s at %s\n",
		path, what, was, rec.ID(), w.Cfg.Remote, w.Cfg.Branch, short(tip))
	if act.IsRelease(what) {
		a.warnf("%s reads as a release: with it set aside, the grants it would have ended stand. If the release was real, record it again\n", path)
	}
	if n := len(after.Problems); n > 0 {
		a.warnf("the ledger still fails verification: %d problem%s remain%s, the next %s\n", n, plural(n, "", "s"), plural(n, "s", ""), after.Problems[0])
	}
	return nil
}

// alreadySetAside names the set-aside that already takes path out, or "".
func alreadySetAside(l *ledger.Ledger, path string) string {
	for _, s := range l.SetAside {
		if s.Path == path {
			return ledger.AsideLine(s.By)
		}
	}
	return ""
}

func setAsideWas(l *ledger.Ledger, path string) string {
	for _, s := range l.SetAside {
		if s.Path == path {
			return s.Was
		}
	}
	return "nothing a reader counts"
}

var recordID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// locate finds the file a person named, by its path on the ledger tip or by
// a record's id, and reads it.
func locate(r gitx.Repo, tip, ref string) (string, []byte, error) {
	path := ref
	if recordID.MatchString(ref) {
		files, err := r.LsTree(tip)
		if err != nil {
			return "", nil, err
		}
		var found []string
		for _, f := range files {
			if strings.HasSuffix(f.Path, "/"+ref+".json") {
				found = append(found, f.Path)
			}
		}
		if len(found) != 1 {
			return "", nil, exit(ExitRefused, "refusing to set aside: %d files on the ledger have id %s; name one by its path", len(found), ref)
		}
		path = found[0]
	}
	if err := act.ValidTarget(path); err != nil {
		return "", nil, exit(ExitError, "%v", err)
	}
	data, err := ledger.File(r, tip, path)
	if err != nil {
		return "", nil, err
	}
	if data == nil {
		return "", nil, exit(ExitRefused, "refusing to set aside: there is no file %s on the ledger at %s", path, short(tip))
	}
	return path, data, nil
}

// signAside signs a set-aside with key under its authority's namespace. The
// signature is verified before it is returned, and the envelope names key.
func signAside(key sig.Signer, s act.Aside) (act.AsideRecord, error) {
	env, err := ledger.Sign(key, s.Namespace(), s.Canonical())
	if err != nil {
		return act.AsideRecord{}, err
	}
	return act.AsideRecord{Aside: s, Sig: env}, nil
}

// admitWith reads the ledger as the writer's trust would with the new
// set-aside on it, and refuses unless the set-aside counts and the ledger
// gains no problem. A ledger that already fails verification takes a
// set-aside only when it clears at least one of its problems: that is how
// the recovery key brings a stopped gate back, and nothing else is recorded
// onto such a ledger.
func admitWith(raw *ledger.Ledger, rec act.AsideRecord, target []byte, trust ledger.Trust, before *ledger.Ledger) (*ledger.Ledger, error) {
	after := raw.WithAside(rec, target)
	after.Admit(trust)
	p := rec.Aside.Path()
	for _, prob := range after.Problems {
		if prob.Path == p {
			return nil, exit(ExitRefused, "refusing to set aside: the set-aside would not count: %s", prob.Detail)
		}
	}
	for _, o := range after.LeftOut {
		if o.Path == p {
			return nil, exit(ExitRefused, "refusing to set aside: the set-aside would be left out by this writer's signer rules: %s", o.Detail)
		}
	}
	left := map[string]int{}
	for _, prob := range before.Problems {
		left[prob.String()]++
	}
	for _, prob := range after.Problems {
		if left[prob.String()] == 0 {
			return nil, exit(ExitRefused, "refusing to set aside: the ledger would gain a problem: %s", prob)
		}
		left[prob.String()]--
	}
	if len(before.Problems) > 0 && len(after.Problems) == len(before.Problems) {
		return nil, exit(ExitInvalid, "refusing to record onto a ledger that fails verification: this set-aside clears none of its problems; the first is %s", before.Problems[0])
	}
	return after, nil
}

// publishAside commits the set-aside in the writer clone and pushes it.
func (a *app) publishAside(w *ledger.Writer, rec act.AsideRecord) (string, error) {
	added, err := w.AppendAside(rec)
	if err != nil {
		return "", err
	}
	if !added {
		return "", exit(ExitRefused, "set-aside %s is already on the ledger", short(rec.ID()))
	}
	res, err := w.Sync()
	if err != nil {
		return "", exit(ExitRefused, "recorded set-aside %s in the writer clone, and it is not on the forge: %v. Run writ sync", short(rec.ID()), err)
	}
	a.reportSync(ledger.SyncResult{Lost: res.Lost, Rewound: res.Rewound, United: res.United, Replayed: res.Replayed})
	return res.Tip, nil
}
