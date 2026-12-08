package canonical

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/pbleisch/writ/internal/corpus"
)

// keptStatus is the part of `kept status --json` the golden comparison reads.
type keptStatus struct {
	Artifacts []struct {
		ID       string `json:"id"`
		Standing struct {
			Reason string `json:"reason"`
			Hash   string `json:"hash"`
			Norm   int    `json:"norm"`
			// GrantedHash is set only in kept-docs.status.json: the hash kept's
			// own ledger recorded when the entry was ratified.
			GrantedHash string `json:"granted_hash"`
		} `json:"standing"`
	} `json:"artifacts"`
}

// Writ's whole claim to read kept's hashes rests on this test: for every
// corpus in testdata/golden, kept's own output names the same entries and the
// same binding hashes writ computes, and writ refuses exactly where kept found
// nothing to bind. See testdata/golden/README.md for how the files were made.
func TestWritAgreesWithKept(t *testing.T) {
	for _, tc := range []struct{ name, dir, golden string }{
		{"kept's own fixture", "testdata/golden/kept-fixture", "testdata/golden/kept-fixture.status.json"},
		{"writ's vectors", "testdata/golden/vectors", "testdata/golden/vectors.status.json"},
		{"the lab corpus", "../../testdata/lab/docs", "testdata/golden/lab.status.json"},
		{"kept's own corpus", "testdata/golden/kept-docs", "testdata/golden/kept-docs.status.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(tc.golden)
			if err != nil {
				t.Fatal(err)
			}
			var want keptStatus
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatal(err)
			}

			c, err := corpus.Load(corpus.DirSource{Dir: filepath.FromSlash(tc.dir)}, "")
			if err != nil {
				t.Fatalf("load: %v", err)
			}

			var keptIDs, writIDs []string
			for _, a := range want.Artifacts {
				keptIDs = append(keptIDs, a.ID)
			}
			for _, e := range c.All() {
				writIDs = append(writIDs, e.ID)
			}
			sort.Strings(keptIDs)
			if !equal(keptIDs, writIDs) {
				t.Fatalf("kept read entries %v and writ read %v", keptIDs, writIDs)
			}

			hashed, granted := 0, 0
			for _, a := range want.Artifacts {
				e, _ := c.Get(a.ID)
				sc, _ := c.Schemas.For(e.Kind)
				got, err := Bind(e, sc)
				if a.Standing.Hash == "" {
					var u *Unbindable
					if !errors.As(err, &u) {
						t.Errorf("%s: kept found nothing to bind and writ hashed it as %s (err %v)", a.ID, got, err)
					}
					continue
				}
				if err != nil {
					t.Errorf("%s: kept hashed it as %s and writ refused: %v", a.ID, a.Standing.Hash, err)
					continue
				}
				if got.String() != a.Standing.Hash || got.Norm != a.Standing.Norm {
					t.Errorf("%s: kept says %s (norm %d) and writ says %s (norm %d)",
						a.ID, a.Standing.Hash, a.Standing.Norm, got, got.Norm)
				}
				if g := a.Standing.GrantedHash; g != "" && got.String() != g {
					t.Errorf("%s: kept's ledger granted %s and writ computes %s", a.ID, g, got)
				}
				if a.Standing.GrantedHash != "" {
					granted++
				}
				hashed++
			}
			t.Logf("%d entries hashed, %d of them against a hash kept's ledger granted", hashed, granted)
			if hashed == 0 {
				t.Fatal("no entry was hashed, so this compared nothing")
			}
		})
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
