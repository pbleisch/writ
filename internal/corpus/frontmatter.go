package corpus

import (
	"bytes"
	"errors"
	"strings"

	"github.com/goccy/go-yaml"
)

// The frontmatter reader is lifted from kept's internal/corpus/frontmatter.go
// at 29d819c. The body it produces lands in the binding preimage, so every rule
// here is part of norm:1.

var errNoFrontmatter = errors.New("no frontmatter block")

const fence = "---"

// normalize drops a leading byte-order mark and turns CRLF and lone CR into LF,
// so one file reads the same on any checkout.
func normalize(src []byte) []byte {
	src = bytes.TrimPrefix(src, []byte{0xEF, 0xBB, 0xBF})
	src = bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(src, []byte("\r"), []byte("\n"))
}

// split separates the frontmatter block from the markdown body. The block opens
// on the first line with a --- fence and closes on the next line that is --- or
// ... on its own.
func split(src []byte) (front []byte, body string, err error) {
	text := string(normalize(src))
	if !strings.HasPrefix(text, fence) {
		return nil, "", errNoFrontmatter
	}
	rest := text[len(fence):]
	nl := strings.IndexByte(rest, '\n')
	if nl == -1 || strings.TrimSpace(rest[:nl]) != "" {
		return nil, "", errNoFrontmatter
	}
	rest = rest[nl+1:]

	var block []string
	for {
		line, remainder, more := strings.Cut(rest, "\n")
		trimmed := strings.TrimRight(line, " \t")
		if trimmed == fence || trimmed == "..." {
			return []byte(strings.Join(block, "\n")), trimBody(remainder), nil
		}
		if !more {
			return nil, "", errors.New("frontmatter block is never closed")
		}
		block = append(block, line)
		rest = remainder
	}
}

// trimBody drops the blank lines between the closing fence and the prose, and
// the trailing whitespace at the end of the file.
func trimBody(s string) string {
	return strings.TrimRight(strings.TrimLeft(s, "\n"), " \t\n")
}

// decode reads a frontmatter block into the keys it declared.
func decode(front []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(front)) == 0 {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := yaml.Unmarshal(front, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}
