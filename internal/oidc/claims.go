package oidc

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"
)

var reservedClaims = map[string]bool{
	"sub": true, "iss": true, "aud": true, "exp": true, "iat": true, "nbf": true,
	"auth_time": true, "nonce": true, "acr": true, "amr": true, "azp": true,
	"at_hash": true, "c_hash": true, "jti": true, "sid": true, "act": true,
	"client_id": true, "email": true, "email_verified": true,
}

// ReservedClaim reports whether an extra claim may not have this name. Some apps ignore the case of a name.
func ReservedClaim(name string) bool {
	return reservedClaims[strings.ToLower(name)]
}

func (s *Storage) fillUserinfo(ctx context.Context, info *oidc.UserInfo, userID, clientID string, scopes []string) error {
	var email, name, username string
	var verified bool
	err := s.db.QueryRowContext(ctx, `SELECT email, display_name, email_verified, COALESCE(username,'') FROM users WHERE id=? AND disabled=0`, userID).Scan(&email, &name, &verified, &username)
	if err != nil && (userID != clientID || !errors.Is(err, sql.ErrNoRows)) {
		return fmt.Errorf("load user: %w", err)
	}
	groups, err := s.userGroups(ctx, userID)
	if err != nil {
		return err
	}
	extra, err := s.extraClaims(ctx, clientID)
	if err != nil {
		return err
	}

	info.Subject = userID
	info.Claims = map[string]any{"groups": groups}
	if len(scopes) == 0 || hasScope(scopes, oidc.ScopeEmail) {
		info.UserInfoEmail = oidc.UserInfoEmail{Email: email, EmailVerified: oidc.Bool(verified)}
	}
	if len(scopes) == 0 || hasScope(scopes, oidc.ScopeProfile) {
		info.UserInfoProfile = oidc.UserInfoProfile{Name: name, PreferredUsername: s.preferredUsername(ctx, clientID, email, username)}
	}
	for key, source := range extra {
		switch key {
		case "name":
			info.Name = ""
		case "preferred_username":
			info.PreferredUsername = ""
		}
		switch source {
		case "user.id":
			info.Claims[key] = userID
		case "user.email":
			info.Claims[key] = email
		case "user.display_name":
			info.Claims[key] = name
		case "groups":
			info.Claims[key] = groups
		default:
			if literal, ok := strings.CutPrefix(source, "literal:"); ok {
				info.Claims[key] = literal
			}
		}
	}
	return nil
}

func (s *Storage) preferredUsername(ctx context.Context, clientID, email, username string) string {
	var claim string
	s.db.QueryRowContext(ctx, `SELECT username_claim FROM oidc_clients WHERE client_id=?`, clientID).Scan(&claim)
	if claim == "username" && username != "" {
		return username
	}
	return email
}

func (s *Storage) userGroups(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT gr.name FROM groups gr
		 INNER JOIN group_members gm ON gm.group_id = gr.id
		 WHERE gm.user_id=? ORDER BY gr.name`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("load groups: %w", err)
	}
	defer rows.Close()
	groups := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("load groups: %w", err)
		}
		groups = append(groups, name)
	}
	return groups, rows.Err()
}

func (s *Storage) extraClaims(ctx context.Context, clientID string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT claim_key, value_source FROM client_claims WHERE client_id=? ORDER BY created_at`, clientID)
	if err != nil {
		return nil, fmt.Errorf("load claims: %w", err)
	}
	defer rows.Close()
	claims := map[string]string{}
	for rows.Next() {
		var key, source string
		if err := rows.Scan(&key, &source); err != nil {
			return nil, fmt.Errorf("load claims: %w", err)
		}
		if !ReservedClaim(key) {
			claims[key] = source
		}
	}
	return claims, rows.Err()
}
