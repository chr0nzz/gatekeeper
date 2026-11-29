package queries

import (
	"context"
	"database/sql"
	"encoding/hex"

	"github.com/chr0nzz/gatekeeper/internal/auth"
)

var sealedColumns = []struct{ table, column string }{
	{"oidc_clients", "client_secret"},
	{"oidc_signing_keys", "private_key"},
	{"webhooks", "url"},
	{"webhooks", "token"},
	{"webhooks", "password"},
	{"webhooks", "topic"},
}

// SealStored encrypts secrets that an older version, or a restored backup, left readable in the database.
func SealStored(ctx context.Context, db *sql.DB, key []byte) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	changed := 0
	for _, c := range sealedColumns {
		n, err := sealColumn(ctx, tx, key, c.table, c.column)
		if err != nil {
			return err
		}
		changed += n
	}
	n, err := sealColumn(ctx, tx, key, "settings", "value")
	if err != nil {
		return err
	}
	changed += n
	if err := tx.Commit(); err != nil {
		return err
	}
	var cleaned int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&cleaned); err != nil {
		return err
	}
	if changed == 0 && cleaned == 1 {
		return nil
	}
	for _, q := range []string{`PRAGMA user_version=0`, `VACUUM`, `PRAGMA wal_checkpoint(TRUNCATE)`, `PRAGMA user_version=1`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

func sealColumn(ctx context.Context, tx *sql.Tx, key []byte, table, column string) (int, error) {
	name := "rowid"
	if table == "settings" {
		name = "key"
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+name+`, `+column+` FROM `+table+` WHERE `+column+`!=''`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	plain := map[string]string{}
	for rows.Next() {
		var id, value string
		if err := rows.Scan(&id, &value); err != nil {
			return 0, err
		}
		if auth.IsSealed(value) {
			continue
		}
		if table == "settings" {
			if !IsSecretKey(id) {
				continue
			}
			if old, err := auth.DecryptSecret(value, key); err == nil {
				value = string(old)
			} else if oldCiphertext(value) {
				continue
			}
		}
		plain[id] = value
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for id, value := range plain {
		sealed, err := auth.Seal(value, key)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET `+column+`=? WHERE `+name+`=?`, sealed, id); err != nil {
			return 0, err
		}
	}
	return len(plain), nil
}

// oldCiphertext reports whether a value looks encrypted with another SECRET_KEY. A 64 character value is a plain key.
func oldCiphertext(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) > 28 && len(raw) != 32
}
