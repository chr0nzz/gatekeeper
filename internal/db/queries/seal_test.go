package queries

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chr0nzz/gatekeeper/internal/auth"
	"github.com/chr0nzz/gatekeeper/internal/db"
)

func TestSealStoredLeavesNoReadableSecret(t *testing.T) {
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	path := filepath.Join(t.TempDir(), "g.db")
	conn, err := db.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	garage := strings.Repeat("ab", 32)
	old, _ := auth.EncryptSecret([]byte("plain-smtp"), key)
	foreign, _ := auth.EncryptSecret([]byte("plain-other"), []byte("another-secret-key-another-secret"))
	for _, q := range []string{
		`INSERT INTO oidc_clients (id, client_id, client_secret, redirect_uris, name, created_at) VALUES ('c','app','plain-client','[]','App',0)`,
		`INSERT INTO oidc_signing_keys (id, private_key, algorithm, created_at) VALUES ('k','plain-signing','RS256',0)`,
		`INSERT INTO webhooks (id, name, type, enabled, url, token, password, topic, events, created_at) VALUES ('w','W','ntfy_self',1,'https://plain-url','plain-token','plain-password','plain-topic','all',0)`,
		`INSERT INTO settings (key, value) VALUES ('backup_s3_secret_key','` + garage + `'),('smtp_password','` + old + `'),('social_google_client_secret','plain-google'),('social_discord_client_secret','` + foreign + `'),('smtp_host','mail.example.com')`,
	} {
		if _, err := conn.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for range 2 {
		if err := SealStored(ctx, conn, key); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(path + "*")
	for _, file := range files {
		raw, _ := os.ReadFile(file)
		for _, secret := range []string{"plain-", garage} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Errorf("%s still holds %q", filepath.Base(file), secret)
			}
		}
	}
	settings := NewSettingsStore(conn)
	settings.SetCipher(auth.NewSettingsCipher(key))
	for name, want := range map[string]string{"backup_s3_secret_key": garage, "smtp_password": "plain-smtp", "social_google_client_secret": "plain-google", "smtp_host": "mail.example.com", "social_discord_client_secret": foreign} {
		if got := settings.Get(ctx, name, ""); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	wh, err := NewWebhookStore(conn, key).GetWebhook(ctx, "w")
	if err != nil || wh.URL != "https://plain-url" || wh.Token != "plain-token" || wh.Password != "plain-password" || wh.Topic != "plain-topic" {
		t.Errorf("webhook = %+v, %v", wh, err)
	}
	var sealed string
	conn.QueryRow(`SELECT client_secret FROM oidc_clients`).Scan(&sealed)
	if plain, err := auth.Unseal(sealed, key); err != nil || plain != "plain-client" {
		t.Errorf("client secret = %q, %v", plain, err)
	}
	if _, err := auth.Unseal(sealed, []byte("wrong-key")); err == nil {
		t.Error("another key opened a secret")
	}
}
