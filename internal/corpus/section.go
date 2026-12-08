package corpus

import (
	"strings"

	"github.com/pbleisch/writ/internal/schema"
)

// The section splitter is lifted from kept's internal/corpus/section.go at
// 29d819c (kept decision 0040). Everything in this file is frozen: a section's
// identifier and text land in a binding preimage.

// Section is one H2 and the prose beneath it.
type Section struct {
	// ID is what schema.SectionID produced from the heading.
	ID string
	// Heading is the heading's text as authored.
	Heading string
	// Text is the prose from the end of the heading line to the next H2 or the
	// end of the body, with leading and trailing blank lines removed.
	Text string
	// Line is where the heading was, 1-based within the body.
	Line int
}

// Sections splits a body into its H2 sections, in the order they were written.
// Text before the first H2 belongs to no section.
func Sections(body string) []Section {
	lines := strings.Split(body, "\n")

	var out []Section
	var fenced bool
	var fence string
	start := -1

	closeSection := func(end int) {
		if start >= 0 {
			out[len(out)-1].Text = trimBlankLines(lines[start:end])
		}
	}

	for i, line := range lines {
		if marker, ok := codeFence(line); ok {
			switch {
			case !fenced:
				fenced, fence = true, marker
			case strings.HasPrefix(marker, fence):
				fenced, fence = false, ""
			}
			continue
		}
		if fenced {
			continue
		}
		heading, ok := headingText(line)
		if !ok {
			continue
		}
		id := schema.SectionID(heading)
		if id == "" {
			continue
		}
		closeSection(i)
		out = append(out, Section{ID: id, Heading: heading, Line: i + 1})
		start = i + 1
	}
	closeSection(len(lines))
	return out
}

// headingText returns an ATX H2's text, or false if the line is not one. Column
// zero and a space after the marker, both deliberately strict.
func headingText(line string) (string, bool) {
	if !strings.HasPrefix(line, "##") {
		return "", false
	}
	rest := line[2:]
	if rest != "" && !strings.HasPrefix(rest, " ") {
		return "", false
	}
	text := strings.TrimRight(rest, " \t")
	if trimmed := strings.TrimRight(text, "#"); trimmed != text {
		if end := strings.TrimRight(trimmed, " \t"); end != trimmed || trimmed == "" {
			text = end
		}
	}
	return strings.TrimSpace(text), true
}

// codeFence reports whether a line opens or closes a fenced code block, and
// with which marker.
func codeFence(line string) (string, bool) {
	trimmed := strings.TrimLeft(line, " ")
	for _, c := range []string{"```", "~~~"} {
		if strings.HasPrefix(trimmed, c) {
			run := 0
			for run < len(trimmed) && trimmed[run] == c[0] {
				run++
			}
			return trimmed[:run], true
		}
	}
	return "", false
}

// trimBlankLines drops the blank lines at both ends of a section's prose.
func trimBlankLines(lines []string) string {
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return strings.Join(lines, "\n")
}
