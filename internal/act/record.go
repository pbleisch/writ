package act

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Record is an act and its signature: the content of one file.
type Record struct {
	Act Act
	// Sig is an armored SSH signature (ssh-keygen -Y sign -n writ-act@v1) over
	// Act.Canonical().
	Sig string
}

// ID is the act's id.
func (r Record) ID() string { return r.Act.ID() }

// File renders the record as its file. The rendering is fixed, sorted and
// indented so a person can read an act in the forge, and it is the only
// accepted form: Parse refuses any other bytes, so a file's bytes are a
// function of its act and signature alone.
func (r Record) File() []byte { return render("act", r.Act.fields(), r.Sig) }

// render writes a signed record's file: one object holding the record under
// its name, then its signature.
func render(name string, fs []field, sig string) []byte {
	var b strings.Builder
	b.WriteString("{\n  ")
	writeString(&b, name)
	b.WriteString(": {\n")
	for i, f := range fs {
		b.WriteString("    ")
		writeString(&b, f.key)
		b.WriteString(": ")
		f.write(&b)
		if i < len(fs)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("  },\n  \"sig\": ")
	writeString(&b, sig)
	b.WriteString("\n}\n")
	return []byte(b.String())
}

// Parse reads one act file. It refuses anything that is not exactly the file
// a writer of this version would have written for this act: an unknown or
// missing key, a value of the wrong type, an invalid act, a different
// rendering of the same values, or a path that does not name the act.
func Parse(path string, data []byte) (Record, error) {
	var top map[string]json.RawMessage
	if err := strictDecode(data, &top); err != nil {
		return Record{}, fmt.Errorf("not a JSON object: %w", err)
	}
	if err := exactKeys("the file", top, []string{"act", "sig"}); err != nil {
		return Record{}, err
	}
	var sig string
	if err := json.Unmarshal(top["sig"], &sig); err != nil {
		return Record{}, fmt.Errorf("sig is not a string")
	}
	var raw map[string]json.RawMessage
	if err := strictDecode(top["act"], &raw); err != nil {
		return Record{}, fmt.Errorf("act is not a JSON object: %w", err)
	}

	var a Act
	strs := map[string]*string{
		"at": &a.At, "at_commit": &a.AtCommit, "entry": &a.Entry,
		"kind": &a.Kind, "recorded_by": &a.RecordedBy, "source": &a.Source,
	}
	ints := map[string]*int{"v": &a.V}
	// The version, the kind and whether a tool made it decide which keys the
	// act must have.
	if kindRaw, ok := raw["kind"]; ok {
		_ = json.Unmarshal(kindRaw, &a.Kind)
	}
	if vRaw, ok := raw["v"]; ok {
		a.V, _ = strconv.Atoi(string(vRaw))
	}
	want := []string{"at", "at_commit", "entry", "kind", "recorded_by", "source", "v"}
	if _, tool := raw["tool"]; tool {
		strs["tool"], strs["result"], strs["report"] = &a.Tool, &a.Result, &a.Report
		want = append(want, "tool", "result", "report")
	} else {
		strs["by"], strs["words"] = &a.By, &a.Words
		want = append(want, "by", "words")
	}
	grant := a.Kind != Retire
	if grant {
		strs["hash"] = &a.Hash
		want = append(want, "hash")
	}
	if a.V == Legacy {
		if grant {
			ints["norm"] = &a.Norm
			want = append(want, "norm")
		}
	} else {
		strs["verb"] = &a.Verb
		want = append(want, "verb")
		if grant {
			strs["binder"] = &a.Binder
			want = append(want, "binder")
		}
	}
	if err := exactKeys("the act", raw, want); err != nil {
		return Record{}, err
	}
	for k, p := range strs {
		if err := json.Unmarshal(raw[k], p); err != nil {
			return Record{}, fmt.Errorf("%s is not a string", k)
		}
	}
	for k, p := range ints {
		n, err := strconv.Atoi(string(raw[k]))
		if err != nil {
			return Record{}, fmt.Errorf("%s is not an integer", k)
		}
		*p = n
	}
	if err := a.Validate(); err != nil {
		return Record{}, err
	}

	r := Record{Act: a, Sig: sig}
	if !bytes.Equal(r.File(), data) {
		return Record{}, fmt.Errorf("the file is not in writ's canonical form, so its bytes are not a function of its act")
	}
	if path != a.Path() {
		return Record{}, fmt.Errorf("the act's own path is %s", a.Path())
	}
	return r, nil
}

func strictDecode(data []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(into); err != nil {
		return err
	}
	if d.More() {
		return fmt.Errorf("trailing data")
	}
	return nil
}

func exactKeys(what string, m map[string]json.RawMessage, want []string) error {
	var missing, extra []string
	for _, k := range want {
		if _, ok := m[k]; !ok {
			missing = append(missing, k)
		}
	}
	for k := range m {
		if !slices.Contains(want, k) {
			extra = append(extra, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	switch {
	case len(missing) > 0:
		return fmt.Errorf("%s lacks %s", what, strings.Join(missing, ", "))
	case len(extra) > 0:
		return fmt.Errorf("%s has keys this writ does not know: %s", what, strings.Join(extra, ", "))
	}
	return nil
}
