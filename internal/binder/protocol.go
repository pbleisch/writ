package binder

// The protocol an external binder speaks. It is an executable named
// writ-binder-<name>, run with one of three subcommands:
//
//	describe                         -> {"binder":"<name>","version":N}
//	list <git-dir> <commit>          -> one JSON object per line, for every entry:
//	                                    {"id":"kind:slug","path":"...","hash":"sha256:<64 hex>"}
//	                                    {"id":"kind:slug","path":"...","unbindable":"why"}
//	                                    and for anything skipped that is not an entry:
//	                                    {"problem":"...","detail":"..."}
//	bind <git-dir> <commit> <id>     -> one line, an entry as list prints it;
//	                                    exit 3 when there is no such entry
//
// Exit 0 is an answer. Any other exit (3 from bind aside) is an error, and
// stderr says why. A binder reads the commit's objects (git ls-tree, git
// cat-file) and never a working tree, and it answers the same bytes every time
// it is asked the same question. writ runs it in an empty directory.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/pbleisch/writ/internal/ids"
)

// ExitNoEntry is the exit code of bind when there is no such entry.
const ExitNoEntry = 3

// describeLine is describe's answer.
type describeLine struct {
	Binder  string `json:"binder"`
	Version int    `json:"version"`
}

// EncodeDescribe writes describe's answer.
func EncodeDescribe(w io.Writer, id ids.Binder) error {
	return writeLine(w, describeLine{Binder: id.Name, Version: id.Version})
}

// DecodeDescribe reads describe's answer.
func DecodeDescribe(out []byte) (ids.Binder, error) {
	lines := splitLines(out)
	if len(lines) != 1 {
		return ids.Binder{}, fmt.Errorf("describe printed %d lines, and one was expected", len(lines))
	}
	raw, err := object(lines[0])
	if err != nil {
		return ids.Binder{}, fmt.Errorf("describe: %w", err)
	}
	if err := keys(raw, []string{"binder", "version"}); err != nil {
		return ids.Binder{}, fmt.Errorf("describe: %w", err)
	}
	var d describeLine
	if err := json.Unmarshal(raw["binder"], &d.Binder); err != nil {
		return ids.Binder{}, fmt.Errorf("describe: binder is not a string")
	}
	if err := json.Unmarshal(raw["version"], &d.Version); err != nil {
		return ids.Binder{}, fmt.Errorf("describe: version is not an integer")
	}
	id := ids.Binder{Name: d.Binder, Version: d.Version}
	if _, err := ids.ParseBinder(id.String()); err != nil {
		return ids.Binder{}, fmt.Errorf("describe: %w", err)
	}
	return id, nil
}

// EncodeListing writes a listing as list prints it: entries sorted by id,
// then problems in the order found.
func EncodeListing(w io.Writer, l *Listing) error {
	items := slices.Clone(l.Items)
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	for _, it := range items {
		if err := writeLine(w, it); err != nil {
			return err
		}
	}
	for _, p := range l.Problems {
		if err := writeLine(w, p); err != nil {
			return err
		}
	}
	return nil
}

// EncodeItem writes bind's answer.
func EncodeItem(w io.Writer, it *Item) error { return writeLine(w, it) }

// DecodeListing reads list's answer. A line that is not an entry or a problem
// as the protocol spells them is refused, with its line number.
func DecodeListing(out []byte) (*Listing, error) {
	l := &Listing{}
	for i, line := range splitLines(out) {
		raw, err := object(line)
		if err != nil {
			return nil, fmt.Errorf("list line %d: %w", i+1, err)
		}
		if _, ok := raw["problem"]; ok {
			var p Problem
			if err := keys(raw, []string{"problem", "detail"}); err != nil {
				return nil, fmt.Errorf("list line %d: %w", i+1, err)
			}
			if json.Unmarshal(raw["problem"], &p.Problem) != nil || json.Unmarshal(raw["detail"], &p.Detail) != nil {
				return nil, fmt.Errorf("list line %d: problem and detail are strings", i+1)
			}
			l.Problems = append(l.Problems, p)
			continue
		}
		it, err := item(raw)
		if err != nil {
			return nil, fmt.Errorf("list line %d: %w", i+1, err)
		}
		l.Items = append(l.Items, it)
	}
	return l, nil
}

// DecodeItem reads bind's answer.
func DecodeItem(out []byte) (*Item, error) {
	lines := splitLines(out)
	if len(lines) != 1 {
		return nil, fmt.Errorf("bind printed %d lines, and one was expected", len(lines))
	}
	raw, err := object(lines[0])
	if err != nil {
		return nil, fmt.Errorf("bind: %w", err)
	}
	it, err := item(raw)
	if err != nil {
		return nil, fmt.Errorf("bind: %w", err)
	}
	return &it, nil
}

func item(raw map[string]json.RawMessage) (Item, error) {
	var it Item
	_, hashed := raw["hash"]
	_, unbindable := raw["unbindable"]
	switch {
	case hashed && unbindable:
		return it, fmt.Errorf("an entry has a hash or is unbindable, not both")
	case hashed:
		if err := keys(raw, []string{"id", "path", "hash"}); err != nil {
			return it, err
		}
	default:
		if err := keys(raw, []string{"id", "path", "unbindable"}); err != nil {
			return it, err
		}
	}
	for k, p := range map[string]*string{"id": &it.ID, "path": &it.Path, "hash": &it.Hash, "unbindable": &it.Unbindable} {
		if v, ok := raw[k]; ok {
			if err := json.Unmarshal(v, p); err != nil {
				return it, fmt.Errorf("%s is not a string", k)
			}
		}
	}
	return it, nil
}

func splitLines(out []byte) [][]byte {
	var lines [][]byte
	for line := range bytes.SplitSeq(out, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

func object(line []byte) (map[string]json.RawMessage, error) {
	var raw map[string]json.RawMessage
	d := json.NewDecoder(bytes.NewReader(line))
	if err := d.Decode(&raw); err != nil || raw == nil {
		return nil, fmt.Errorf("not a JSON object: %.80s", line)
	}
	if d.More() {
		return nil, fmt.Errorf("more than one JSON value on a line: %.80s", line)
	}
	return raw, nil
}

// keys requires exactly the wanted keys.
func keys(raw map[string]json.RawMessage, want []string) error {
	var missing, extra []string
	for _, k := range want {
		if _, ok := raw[k]; !ok {
			missing = append(missing, k)
		}
	}
	for k := range raw {
		if !slices.Contains(want, k) {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	switch {
	case len(missing) > 0:
		return fmt.Errorf("lacks %s", strings.Join(missing, ", "))
	case len(extra) > 0:
		return fmt.Errorf("has keys the protocol does not define: %s", strings.Join(extra, ", "))
	}
	return nil
}

func writeLine(w io.Writer, v any) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(b.Bytes())
	return err
}
