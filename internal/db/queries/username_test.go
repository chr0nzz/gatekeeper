package queries

import (
	"context"
	"testing"
	"time"
)

func TestSuggestUsername(t *testing.T) {
	for email, want := range map[string]string{
		"Ali@cmail.co":            "ali",
		"jo.ann+news@example.com": "jo.annnews",
		"x@example.com":           "",
		"ÄÖ@example.com":          "",
		"a-very-long-name-that-goes-on-and-on@example.com": "a-very-long-name-that-goes-on-an",
	} {
		if got := SuggestUsername(email); got != want {
			t.Errorf("SuggestUsername(%q) = %q, want %q", email, got, want)
		}
	}
}

func TestUsernames(t *testing.T) {
	ctx := context.Background()
	conn := queriesTestDB(t)
	store := NewUserStore(conn)
	ali, _ := store.Create(ctx, "ali@example.com", "", false)
	sam, _ := store.Create(ctx, "sam@example.com", "", false)

	for _, bad := range []string{"A", "Ali", "ali smith", "ali@home", "abcdefghijklmnopqrstuvwxyz0123456"} {
		if err := store.SetUsername(ctx, ali, bad); err != ErrUsernameInvalid {
			t.Errorf("%q: %v, want invalid", bad, err)
		}
	}
	if err := store.SetUsername(ctx, ali, "ali"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if u, _ := store.GetByID(ctx, ali); u.Username != "ali" {
		t.Errorf("username = %q", u.Username)
	}
	if err := store.SetUsername(ctx, sam, "ali"); err != ErrUsernameTaken {
		t.Errorf("taken: %v", err)
	}
	if err := store.CheckUsername(ctx, "", "ali"); err != ErrUsernameTaken {
		t.Errorf("new person taking a used name: %v", err)
	}

	if err := store.SetUsername(ctx, ali, "ali.k"); err != nil {
		t.Fatalf("change: %v", err)
	}
	if err := store.SetUsername(ctx, sam, "ali"); err != ErrUsernameHeld {
		t.Errorf("given up name: %v, want held", err)
	}
	if err := store.SetUsername(ctx, ali, "ali"); err != nil {
		t.Errorf("taking your own name back: %v", err)
	}
	if err := store.SetUsername(ctx, sam, "ali.k"); err != ErrUsernameHeld {
		t.Errorf("the name given up on the way back: %v, want held", err)
	}

	if err := store.Delete(ctx, ali); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := store.SetUsername(ctx, sam, "ali"); err != ErrUsernameHeld {
		t.Errorf("a deleted person's name: %v, want held", err)
	}
	conn.Exec(`UPDATE released_usernames SET released_at=?`, time.Now().Add(-31*24*time.Hour).Unix())
	if err := store.SetUsername(ctx, sam, "ali"); err != nil {
		t.Errorf("after 30 days: %v", err)
	}
	if err := store.SetUsername(ctx, sam, ""); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if u, _ := store.GetByID(ctx, sam); u.Username != "" {
		t.Errorf("username after removing = %q", u.Username)
	}
	var null int
	conn.QueryRow(`SELECT COUNT(*) FROM users WHERE username IS NULL`).Scan(&null)
	if null != 1 {
		t.Errorf("removed usernames are stored as %d NULLs, want 1", null)
	}
}
