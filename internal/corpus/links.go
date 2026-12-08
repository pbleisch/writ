package corpus

import (
	"fmt"
	"regexp"
	"strings"
)

// The authored-link readers are lifted from kept's internal/corpus/links.go at
// 29d819c. Only the two sources an entry's own author writes are read: its
// frontmatter and its prose. A _links manifest never binds (kept decision
// 0030), so writ does not read manifests at all.

// LinkSource is where a link was written. Order is priority: a target already
// linked from a higher source is not added again from a lower one.
type LinkSource string

const (
	// FromFrontmatter is a links: entry, the only source that states a relation.
	FromFrontmatter LinkSource = "frontmatter"
	// FromBody is an inline [[type:slug|Display]] in the prose.
	FromBody LinkSource = "body"
)

// Link is one authored edge.
type Link struct {
	Target   string
	Relation string
	From     LinkSource
}

var wikiLink = regexp.MustCompile(`\[\[([^\[\]|]+)(?:\|[^\[\]]*)?\]\]`)

type rawLink struct{ Target, Relation string }

// linksFromFrontmatter reads the links: list. An entry that names nothing is
// skipped and reported.
func linksFromFrontmatter(raw any) ([]rawLink, []string) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, []string{fmt.Sprintf("links is %T and a list was expected", raw)}
	}

	var out []rawLink
	var malformed []string
	for i, item := range items {
		switch t := item.(type) {
		case string:
			if target := strings.TrimSpace(t); target != "" {
				out = append(out, rawLink{Target: target})
				continue
			}
			malformed = append(malformed, fmt.Sprintf("link %d names nothing", i+1))
		default:
			entry := asStringMap(item)
			if entry == nil {
				malformed = append(malformed, fmt.Sprintf("link %d is %T and a target was expected", i+1, item))
				continue
			}
			target := strings.TrimSpace(asString(entry["target"]))
			if target == "" {
				malformed = append(malformed, fmt.Sprintf("link %d has no target", i+1))
				continue
			}
			out = append(out, rawLink{
				Target:   target,
				Relation: strings.TrimSpace(asString(entry["relation"])),
			})
		}
	}
	return out, malformed
}

// linksFromBody finds the inline wiki-links in prose, in the order they are
// written, skipping fenced blocks and inline code spans.
func linksFromBody(body string) []rawLink {
	var out []rawLink
	seen := map[string]bool{}
	for _, m := range wikiLink.FindAllStringSubmatch(stripCode(body), -1) {
		target := strings.TrimSpace(m[1])
		if target == "" || seen[target] {
			continue
		}
		seen[target] = true
		out = append(out, rawLink{Target: target})
	}
	return out
}

// stripCode blanks out fenced blocks and inline code spans, keeping the line
// structure.
func stripCode(body string) string {
	var b strings.Builder
	fenced := ""
	for line := range strings.SplitSeq(body, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case fenced != "":
			if strings.HasPrefix(trimmed, fenced) {
				fenced = ""
			}
			b.WriteByte('\n')
			continue
		case strings.HasPrefix(trimmed, "```"):
			fenced = "```"
			b.WriteByte('\n')
			continue
		case strings.HasPrefix(trimmed, "~~~"):
			fenced = "~~~"
			b.WriteByte('\n')
			continue
		}
		b.WriteString(stripSpans(line))
		b.WriteByte('\n')
	}
	return b.String()
}

// stripSpans removes `code` runs from one line.
func stripSpans(line string) string {
	var b strings.Builder
	for i := 0; i < len(line); {
		if line[i] != '`' {
			b.WriteByte(line[i])
			i++
			continue
		}
		open := i
		for i < len(line) && line[i] == '`' {
			i++
		}
		ticks := line[open:i]
		end := strings.Index(line[i:], ticks)
		if end < 0 {
			b.WriteString(line[open:])
			return b.String()
		}
		i += end + len(ticks)
	}
	return b.String()
}

// merge folds the authored sources into one edge set, in priority order. Within
// a source one target may carry several relations; across sources a target
// already linked is not linked again.
func merge(front, body []rawLink) []Link {
	var out []Link
	claimed := map[string]bool{}
	seen := map[string]bool{}

	for _, g := range []struct {
		from  LinkSource
		links []rawLink
	}{{FromFrontmatter, front}, {FromBody, body}} {
		for _, l := range g.links {
			if claimed[l.Target] {
				continue
			}
			key := l.Target + "\x00" + l.Relation
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Link{Target: l.Target, Relation: l.Relation, From: g.from})
		}
		for _, l := range g.links {
			claimed[l.Target] = true
		}
	}
	return out
}
