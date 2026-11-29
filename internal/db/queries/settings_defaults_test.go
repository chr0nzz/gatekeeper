package queries

import (
	"context"
	"testing"
)

func TestSettingDefaultsApplyUntilSaved(t *testing.T) {
	ctx := context.Background()
	s := NewSettingsStore(queriesTestDB(t))
	s.SetDefaults(map[string]string{"allowed_email_domains": "example.com"})
	if got := s.Get(ctx, "allowed_email_domains", ""); got != "example.com" {
		t.Fatalf("unsaved = %q", got)
	}
	s.Set(ctx, "allowed_email_domains", "")
	if got := s.Get(ctx, "allowed_email_domains", "x"); got != "" {
		t.Fatalf("a cleared setting came back as %q", got)
	}
	if got := s.Get(ctx, "other", "fallback"); got != "fallback" {
		t.Fatalf("other = %q", got)
	}
}
