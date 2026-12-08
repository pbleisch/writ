package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/pbleisch/writ/internal/ledger"
	"github.com/pbleisch/writ/internal/signers"
)

// retireKey lists, at a ledger tip that verifies, every record a key signed:
// the record set a signer list names when it retires the key. A retired key
// counts only for those records, so the one who retires it freezes the set
// from a tip the gate accepts, never from a date the key's holder could claim.
func (a *app) retireKey(args []string) error {
	var o readerOpts
	var key, out, since string
	fs := newFlags("retire-key", a)
	o.register(fs, false)
	o.registerTrust(fs, "the gate's signer list, still listing the key (required)")
	o.registerWitness(fs)
	fs.StringVar(&key, "key", "", "the key to retire: its public key file, or its private key file (required)")
	fs.StringVar(&since, "since", "", "a ledger tip verified before; the ledger must still contain it")
	fs.StringVar(&out, "out", "", "write the record set to this file, which must not exist, instead of to stdout")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || key == "" || o.signers == "" {
		return exit(ExitError, "usage: writ retire-key --key <public key> --signers <file> [--rules <file>] [--since <commit>] [--witness <file>] [--out <file>]")
	}
	pub, err := ledger.PublicKeyOf(key)
	if err != nil {
		return exit(ExitError, "--key: %v", err)
	}
	fp := pub.Fingerprint()
	rd, err := a.reader(o)
	if err != nil {
		return err
	}
	trust, err := rd.trust()
	if err != nil {
		return err
	}
	switch {
	case trust.Signers.Retired(pub) != nil:
		return exit(ExitError, "%s already retires key %s; list its records with the signer list from before its retirement", rd.opts.signers, fp)
	case !trust.Signers.Holds(pub):
		return exit(ExitError, "%s does not list key %s, so none of its records would count; list them with the signer list that still lists it", rd.opts.signers, fp)
	}

	l, _, problems, err := a.verification(rd, since)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		for _, p := range problems {
			a.printf("! %s\n", p)
		}
		a.printf("not listing the records of key %s: the ledger %s at %s fails verification: %d problem%s\n",
			fp, l.Ref.Name, short(l.Ref.Tip), len(problems), plural(len(problems), "", "s"))
		return quiet(ExitInvalid)
	}
	// The ledger as read, before the reader sorted it, so the records set
	// aside are listed too: the key signed them.
	raw, err := ledger.Read(a.repo, l.Ref)
	if err != nil {
		return err
	}
	paths := raw.SignedBy(pub)
	data := signers.FormatRecordSet([]string{
		fmt.Sprintf("The records key %s signed on the ledger %s at %s,", fp, l.Ref.Name, l.Ref.Tip),
		"listed by writ retire-key from that tip, which verified. A signer list line",
		"that retires the key with retired=\"<this file>\" counts its records only here.",
	}, paths)

	file := "<record set>"
	guide := a.err
	if out == "" {
		_, _ = a.out.Write(data)
	} else {
		if err := writeNew(out, data); err != nil {
			return exit(ExitError, "record set not written: %v", err)
		}
		file = filepath.Base(out)
		guide = a.out
		a.printf("listed the %d record%s key %s signed on %s at %s, in %s\n", len(paths), plural(len(paths), "", "s"), fp, l.Ref.Name, short(l.Ref.Tip), out)
	}
	lines := trust.Signers.RetiredLines(pub, file)
	_, _ = fmt.Fprintf(guide, "To retire the key, keep the record set beside the signer list and replace the line%s that list%s it with:\n  %s\n",
		plural(len(lines), "", "s"), plural(len(lines), "s", ""), strings.Join(lines, "\n  "))
	return nil
}

// writeNew writes a file that must not exist yet.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s exists; a record set is written once, to a new file", path)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
