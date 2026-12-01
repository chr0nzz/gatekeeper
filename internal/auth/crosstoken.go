package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

const handoffTTL = 2 * time.Minute

// ErrHandoffInvalid is returned when a handoff token cannot be redeemed.
var ErrHandoffInvalid = errors.New("invalid handoff token")

// HandoffStore issues single-use, host-bound identity handoff tokens.
type HandoffStore struct {
	db *sql.DB
}

// NewHandoffStore creates a HandoffStore.
func NewHandoffStore(db *sql.DB) *HandoffStore {
	return &HandoffStore{db: db}
}

// Create issues a handoff token that only the given host may redeem, for the user of a session.
func (h *HandoffStore) Create(ctx context.Context, userID, sessionID, targetHost string) (string, error) {
	raw, err := randomToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now()
	res, err := h.db.ExecContext(ctx,
		`INSERT INTO handoff_tokens (id, user_id, target_host, created_at, expires_at, session_id)
		 SELECT ?, user_id, ?, ?, ?, id FROM sessions WHERE id=? AND user_id=?`,
		hashToken(raw), targetHost, now.Unix(), now.Add(handoffTTL).Unix(), sessionID, userID,
	)
	if err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return "", ErrHandoffInvalid
	}
	return raw, nil
}

// Peek returns the user of a handoff token without using it up.
func (h *HandoffStore) Peek(ctx context.Context, raw, host string) (string, error) {
	now := time.Now().Unix()
	var userID string
	err := h.db.QueryRowContext(ctx,
		`SELECT user_id FROM handoff_tokens WHERE id=? AND used_at IS NULL AND expires_at>? AND target_host=?
		   AND EXISTS (SELECT 1 FROM sessions s WHERE s.id=handoff_tokens.session_id AND s.expires_at>?)`,
		hashToken(raw), now, host, now).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrHandoffInvalid
	}
	return userID, err
}

// Redeem consumes a handoff token exactly once and returns its user and their session.
func (h *HandoffStore) Redeem(ctx context.Context, raw, host string) (string, Parent, error) {
	now := time.Now().Unix()
	var userID string
	var parent string
	var started int64
	err := h.db.QueryRowContext(ctx,
		`UPDATE handoff_tokens SET used_at=? WHERE id=? AND used_at IS NULL AND expires_at>? AND target_host=?
		   AND EXISTS (SELECT 1 FROM users u WHERE u.id=handoff_tokens.user_id AND u.disabled=0)
		   AND EXISTS (SELECT 1 FROM sessions s WHERE s.id=handoff_tokens.session_id AND s.expires_at>?)
		 RETURNING user_id, session_id, (SELECT created_at FROM sessions s WHERE s.id=handoff_tokens.session_id)`,
		now, hashToken(raw), now, host, now,
	).Scan(&userID, &parent, &started)
	if errors.Is(err, sql.ErrNoRows) {
		return "", Parent{}, ErrHandoffInvalid
	}
	return userID, Parent{parent, time.Unix(started, 0)}, err
}

// CleanExpired removes handoff tokens that are expired or already redeemed.
func (h *HandoffStore) CleanExpired(ctx context.Context) {
	h.db.ExecContext(ctx, `DELETE FROM handoff_tokens WHERE expires_at<? OR used_at IS NOT NULL`, time.Now().Unix())
}

// HashToken returns the stored form of a bearer token.
func HashToken(raw string) string { return hashToken(raw) }

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
