package db

import (
	"path/filepath"
	"testing"
)

func TestMigration028ResetsAdminTOTPOnly(t *testing.T) {
	conn, err := Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, q := range []string{
		`ALTER TABLE admin_users DROP COLUMN totp_last_step`,
		`INSERT INTO admin_users (id, email, password_hash, created_at, totp_enabled) VALUES ('a','a@e.com','x',1,1)`,
		`INSERT INTO users (id, email, created_at, updated_at, totp_enabled, totp_secret) VALUES ('u','u@e.com',1,1,1,'v2:x')`,
		`INSERT INTO totp_recovery_codes (id, user_id, code_hash, created_at) VALUES ('1','admin:a','x',1),('2','u','x',1)`,
	} {
		if _, err := conn.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	sqlText, err := migrations.ReadFile("migrations/028_admin_totp.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(string(sqlText)); err != nil {
		t.Fatal(err)
	}
	var admin, user, codes int
	conn.QueryRow(`SELECT totp_enabled FROM admin_users WHERE id='a'`).Scan(&admin)
	conn.QueryRow(`SELECT totp_enabled FROM users WHERE id='u' AND totp_secret='v2:x'`).Scan(&user)
	conn.QueryRow(`SELECT COUNT(*) FROM totp_recovery_codes`).Scan(&codes)
	if admin != 0 || user != 1 || codes != 1 {
		t.Fatalf("admin=%d user=%d codes=%d, want 0 1 1", admin, user, codes)
	}
}
