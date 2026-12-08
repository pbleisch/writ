package ledger

import (
	"strings"
	"testing"
	"time"
)

func TestStamp(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 500_000_000, time.UTC)
	at := func(d time.Duration) Dated {
		return Dated{Path: "acts/x.json", RecordedBy: "someone", At: now.Truncate(time.Second).Add(d)}
	}
	for _, c := range []struct {
		name string
		seen []Dated
		want string // "" for a refusal
	}{
		{"an empty ledger: now, in whole seconds", nil, "2026-12-07T10:00:00Z"},
		{"every act is older: now", []Dated{at(-time.Hour), at(-time.Second)}, "2026-12-07T10:00:00Z"},
		{"an act at this second: one after it", []Dated{at(0)}, "2026-12-07T10:00:01Z"},
		{"a little skew: one after the latest", []Dated{at(time.Minute), at(-time.Hour)}, "2026-12-07T10:01:01Z"},
		{"exactly MaxLead ahead, stamp included", []Dated{at(MaxLead - time.Second)}, "2026-12-08T10:00:00Z"},
		{"one second past MaxLead", []Dated{at(MaxLead)}, ""},
		{"the last second of the format", []Dated{{Path: "acts/9999/y.json", RecordedBy: "rogue", At: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := Stamp(now, c.seen)
			switch {
			case c.want == "" && err == nil:
				t.Fatalf("Stamp = %s, want a refusal", got)
			case c.want == "":
				last := c.seen[len(c.seen)-1]
				if !strings.Contains(err.Error(), last.Path+", recorded by "+last.RecordedBy) {
					t.Errorf("the refusal does not name the act: %v", err)
				}
			case err != nil:
				t.Fatalf("Stamp refused: %v", err)
			case got != c.want:
				t.Errorf("Stamp = %s, want %s", got, c.want)
			}
		})
	}
}
