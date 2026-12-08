package ledger

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbleisch/writ/internal/gitx"
)

const (
	blobA = "0f69ebceff61ab43c9dc07762071c4eb08814bee"
	blobB = "55c937ecdd3d4aa6304ebb633813d8d199bfb17e"
	blobC = "68f249983cc78a96a2c2aacf42520b40db0b5440"
)

func TestAFileWitnessRoundTripsSortedByPath(t *testing.T) {
	w := WitnessOf([]gitx.TreeFile{
		{Mode: "100644", Blob: blobC, Path: "pins/b.json"},
		{Mode: "100644", Blob: blobA, Path: "README.md"},
		{Mode: "100644", Blob: blobB, Path: "acts/2026/a.json"},
	})
	want := blobA + " README.md\n" + blobB + " acts/2026/a.json\n" + blobC + " pins/b.json\n"
	if got := string(w.Bytes()); got != want {
		t.Fatalf("got:\n%swant:\n%s", got, want)
	}
	back, err := ParseFileWitness(w.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if string(back.Bytes()) != want {
		t.Errorf("parsing changed the witness:\n%s", back.Bytes())
	}
	// A sha256 repository's blob ids are 64 digits.
	if _, err := ParseFileWitness([]byte(strings.Repeat("ab", 32) + " README.md\n")); err != nil {
		t.Errorf("a sha256 blob id: %v", err)
	}
}

func TestAFileWitnessChecksOnlyWhatItHolds(t *testing.T) {
	w := FileWitness{"README.md": blobA, "acts/2026/a.json": blobB}
	tip := []gitx.TreeFile{
		{Blob: blobA, Path: "README.md"},
		{Blob: blobB, Path: "acts/2026/a.json"},
		{Blob: blobC, Path: "acts/2026/new.json"},
	}
	if ps := w.Check(tip); len(ps) != 0 {
		t.Errorf("a tip that only adds was refused: %v", ps)
	}
	ps := w.Check([]gitx.TreeFile{{Blob: blobC, Path: "README.md"}})
	if len(ps) != 2 || ps[0].Path != "README.md" || !strings.Contains(ps[0].Detail, "changed") ||
		ps[1].Path != "acts/2026/a.json" || !strings.Contains(ps[1].Detail, "lacks it") {
		t.Errorf("want README.md changed and acts/2026/a.json lost, got %v", ps)
	}
}

func TestSeedingRefusesAWitnessThatExists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "witness")
	w := FileWitness{"README.md": blobA}
	if err := UpdateFileWitness(path, w); err == nil {
		t.Fatal("update created a witness")
	}
	if err := SeedFileWitness(path, w); err != nil {
		t.Fatal(err)
	}
	if err := SeedFileWitness(path, FileWitness{"README.md": blobB}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("a second seed: %v", err)
	}
	got, err := ReadFileWitness(path)
	if err != nil || got["README.md"] != blobA {
		t.Fatalf("the witness changed: %v %v", got, err)
	}
	if err := UpdateFileWitness(path, FileWitness{"README.md": blobA, "acts/2026/a.json": blobB}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); len(strings.Split(strings.TrimSpace(string(got)), "\n")) != 2 {
		t.Errorf("the update did not land:\n%s", got)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("a temporary file was left beside the witness: %v", entries)
	}
}
