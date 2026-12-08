package schema

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// SectionID turns a heading into the name a schema declares and a hash list
// writes as "body.<id>". Lifted unchanged from kept (decision 0040).
//
// It is frozen: the name lands in a binding preimage, so changing any of it
// re-hashes every entry of every sectioned kind. It is part of what
// canonical.Version names.
//
//	## Context                    → context
//	## What this does not decide  → what-this-does-not-decide
//	## The `run:` line            → the-run-line
//	## Kael's eyes                → kael-s-eyes
func SectionID(heading string) string {
	s := strings.ToLower(norm.NFC.String(heading))

	var b strings.Builder
	b.Grow(len(s))
	dash := false
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
			continue
		}
		dash = true
	}
	return b.String()
}

// IsSectionID reports whether a name is already what SectionID would produce.
func IsSectionID(name string) bool {
	return name != "" && SectionID(name) == name
}
