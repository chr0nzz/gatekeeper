package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chr0nzz/gatekeeper/internal/db/queries"
)

func TestBackupFailureIsRememberedUntilOneWorks(t *testing.T) {
	ctx := context.Background()
	conn, path := bkp2DB(t)
	settings := queries.NewSettingsStore(conn)
	store := queries.NewBackupStore(conn)
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := Check(settings); err != nil {
		t.Fatalf("backups are off, but Check = %v", err)
	}

	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0600); err != nil {
		t.Fatal(err)
	}
	settings.Set(ctx, "backup_storage", "local")
	if Check(settings) == nil {
		t.Error("a missing folder setting was not reported")
	}
	settings.Set(ctx, "backup_local_path", blocked)
	if err := Check(settings); err == nil || !strings.Contains(err.Error(), blocked) {
		t.Errorf("Check = %v, want an error that names the folder", err)
	}
	if Run(ctx, conn, path, key, settings, store) == nil || LastError(settings) == "" {
		t.Error("a failed backup was not remembered")
	}

	dir := t.TempDir()
	settings.Set(ctx, "backup_local_path", dir)
	if err := Check(settings); err != nil {
		t.Errorf("Check = %v for a folder that can be written to", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("Check left %d files behind", len(left))
	}
	if err := Run(ctx, conn, path, key, settings, store); err != nil {
		t.Fatal(err)
	}
	if last := LastError(settings); last != "" {
		t.Errorf("LastError = %q after a backup that worked", last)
	}
}
