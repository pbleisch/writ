package sig

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The algorithm table in docs/cryptography.md, "Algorithm status", is the
// code's table as a person reads it. It must list every algorithm writ knows,
// and nothing else, with the status, OID and sizes the code gives it, so a
// change to either is made to both.
func TestCryptographyInventoryMatchesTheTable(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "cryptography.md"))
	if err != nil {
		t.Fatal(err)
	}
	rows := statusRows(t, string(data))

	want := map[string]string{}
	for _, row := range table {
		want[string(row.name)] = inventoryRow(row)
	}
	for name, got := range rows {
		w, ok := want[name]
		switch {
		case !ok:
			t.Errorf("docs/cryptography.md lists %s, which writ does not know", name)
		case got != w:
			t.Errorf("docs/cryptography.md lists %s as\n  %s\nand the code's table says\n  %s", name, got, w)
		}
	}
	for name, w := range want {
		if _, ok := rows[name]; !ok {
			t.Errorf("docs/cryptography.md does not list %s; add the row\n  %s", name, w)
		}
	}
}

// inventoryRow is a table row as docs/cryptography.md spells it.
func inventoryRow(row algorithm) string {
	return fmt.Sprintf("| %s | %s | %s | %d bytes | %d bytes |",
		row.name, row.status, row.oid, row.publicKeySize, row.signatureSize)
}

// statusRows reads the table under "## Algorithm status": each row, by its
// first cell, with its cells' spacing made single.
func statusRows(t *testing.T, doc string) map[string]string {
	t.Helper()
	_, section, ok := strings.Cut(doc, "\n## Algorithm status\n")
	if !ok {
		t.Fatal(`docs/cryptography.md has no "## Algorithm status" section`)
	}
	if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}
	rows := map[string]string{}
	header := true
	for line := range strings.SplitSeq(section, "\n") {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if header {
			header = false
			continue
		}
		if strings.Trim(cells[0], "-:") == "" {
			continue
		}
		if _, dup := rows[cells[0]]; dup {
			t.Errorf("docs/cryptography.md lists %s twice", cells[0])
		}
		rows[cells[0]] = "| " + strings.Join(cells, " | ") + " |"
	}
	if len(rows) == 0 {
		t.Fatal(`docs/cryptography.md lists no algorithm under "## Algorithm status"`)
	}
	return rows
}
