package oidc

import (
	"context"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestPreferredUsernameFollowsTheApp(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		claim, username, want string
	}{
		{"email", "alice", "alice@example.com"},
		{"username", "alice", "alice"},
		{"username", "", "alice@example.com"},
	} {
		conn := oidcTestDB(t)
		tokenID := seedUserAndToken(t, conn, 1, nil)
		conn.Exec(`UPDATE users SET username=NULLIF(?,'')`, c.username)
		conn.Exec(`UPDATE oidc_clients SET username_claim=?`, c.claim)
		s := NewStorage(conn, "https://auth.example.com", []byte("0123456789abcdef0123456789abcdef"))

		var info oidc.UserInfo
		if err := s.SetUserinfoFromToken(ctx, &info, tokenID, "u1", ""); err != nil {
			t.Fatalf("userinfo: %v", err)
		}
		var idToken oidc.UserInfo
		if err := s.SetUserinfoFromScopes(ctx, &idToken, "u1", "client1", []string{"openid", "profile"}); err != nil {
			t.Fatalf("id token: %v", err)
		}
		var intro oidc.IntrospectionResponse
		if err := s.SetIntrospectionFromToken(ctx, &intro, tokenID, "u1", "client1"); err != nil {
			t.Fatalf("introspection: %v", err)
		}
		for where, got := range map[string]string{"userinfo": info.PreferredUsername, "id token": idToken.PreferredUsername, "introspection": intro.Username, "introspection preferred_username": intro.PreferredUsername} {
			if got != c.want {
				t.Errorf("%s with %s and username %q = %q, want %q", where, c.claim, c.username, got, c.want)
			}
		}
		if info.Email != "alice@example.com" {
			t.Errorf("email changed to %q", info.Email)
		}
	}
}

func TestNewAppsSendTheUsername(t *testing.T) {
	conn := oidcTestDB(t)
	s := NewStorage(conn, "https://auth.example.com", []byte("0123456789abcdef0123456789abcdef"))
	if err := s.CreateClient(context.Background(), "new", "secret", "New", "", "", []string{"https://new.example.com/cb"}); err != nil {
		t.Fatalf("create: %v", err)
	}
	var claim string
	conn.QueryRow(`SELECT username_claim FROM oidc_clients WHERE client_id='new'`).Scan(&claim)
	if claim != "username" {
		t.Errorf("new app sends %q, want username", claim)
	}
}
