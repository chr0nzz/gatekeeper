package db

import (
	"path/filepath"
	"testing"
)

func TestFailedMigrationLeavesNothingBehind(t *testing.T) {
	conn, err := Open(filepath.Join(t.TempDir(), "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if applyMigration(conn, "x.sql", `CREATE TABLE half (id TEXT); INSERT INTO missing VALUES (1);`) == nil {
		t.Fatal("a broken migration was accepted")
	}
	var n int
	conn.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name='half'`).Scan(&n)
	if n != 0 {
		t.Error("half a migration stayed")
	}
}
