package db

import (
	"path/filepath"
	"testing"
)

func TestMigration030KeepsAccessAndShowsTheRule(t *testing.T) {
	conn, err := Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, q := range []string{
		`INSERT INTO oidc_clients (id, client_id, client_secret, redirect_uris, name, created_at, policy_id) VALUES ('c','app','x','[]','App',0,'lost'),('d','open','x','[]','Open',0,'')`,
		`INSERT INTO policy_members (policy_id, user_id) VALUES ('lost','u'),('unused','u')`,
	} {
		if _, err := conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	sqlText, err := migrations.ReadFile("migrations/030_orphaned_policies.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(string(sqlText)); err != nil {
		t.Fatal(err)
	}
	var policies, members int
	conn.QueryRow(`SELECT COUNT(*) FROM policies WHERE id='lost'`).Scan(&policies)
	conn.QueryRow(`SELECT COUNT(*) FROM policy_members`).Scan(&members)
	if policies != 1 || members != 1 {
		t.Fatalf("policies=%d members=%d, want 1 and 1", policies, members)
	}
}
