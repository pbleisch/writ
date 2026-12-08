package ledger

import (
	"fmt"
	"time"

	"github.com/pbleisch/writ/internal/act"
)

// MaxLead is how far past the writer's clock a new act or pin may be stamped.
// Each new record is stamped strictly after every record of its kind on the
// ledger, so a healthy writer runs ahead of its clock only by other writers'
// clock skew and by a burst of records in one second. A record dated further
// ahead is a wrong clock or a planted date, and stamping after it would carry
// every later record with it, out of the format past 9999-12-31T23:59:59Z.
const MaxLead = 24 * time.Hour

// maxLeadWords is MaxLead as a person reads it.
const maxLeadWords = "a day"

// Dated is a record on the ledger as stamping sees it.
type Dated struct {
	Path       string
	RecordedBy string
	At         time.Time
}

// DatedActs lists acts for Stamp.
func DatedActs(recs []act.Record) []Dated {
	out := make([]Dated, len(recs))
	for i, r := range recs {
		out[i] = Dated{Path: r.Act.Path(), RecordedBy: r.Act.RecordedBy, At: r.Act.Time()}
	}
	return out
}

// DatedPins lists pins for Stamp.
func DatedPins(pins []act.PinRecord) []Dated {
	out := make([]Dated, len(pins))
	for i, p := range pins {
		out[i] = Dated{Path: p.Pin.Path(), RecordedBy: p.Pin.RecordedBy, At: p.Pin.Time()}
	}
	return out
}

// Stamp is the time a new record is stamped with: now, in whole UTC seconds,
// and strictly after every record in seen, so one writer's records fold in the
// order it made them. It refuses, naming the record, when that time would be
// more than MaxLead past now.
func Stamp(now time.Time, seen []Dated) (string, error) {
	clock := now.UTC().Truncate(time.Second)
	t := clock
	var latest *Dated
	for i, d := range seen {
		if !t.After(d.At) {
			t, latest = d.At.Add(time.Second), &seen[i]
		}
	}
	if latest != nil && t.Sub(clock) > MaxLead {
		return "", fmt.Errorf("%s, recorded by %s, is dated %s, more than %s past this writer's clock (%s): "+
			"each new record is stamped after every record on the ledger, and writ will not date one that far ahead; "+
			"if this clock is right, that record's date is wrong",
			latest.Path, latest.RecordedBy, latest.At.Format(act.TimeFormat), maxLeadWords, clock.Format(act.TimeFormat))
	}
	return t.Format(act.TimeFormat), nil
}
