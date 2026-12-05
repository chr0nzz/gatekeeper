package queries

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/auth"

	"github.com/google/uuid"
)

// User represents a GateKeeper user.
type User struct {
	ID                  string
	Email               string
	PasswordHash        string
	PasswordlessEnabled bool
	ForcePasswordChange bool
	TOTPEnabled         bool
	Disabled            bool
	PendingApproval     bool
	CreatedAt           int64
	DisplayName         string
	HasAvatar           bool
	Username            string
}

// UserStore handles user CRUD operations.
type UserStore struct {
	db *sql.DB
}

// NewUserStore creates a UserStore.
func NewUserStore(db *sql.DB) *UserStore {
	return &UserStore{db: db}
}

// Create creates a new user. Returns the new user's ID.
func (u *UserStore) Create(ctx context.Context, email, passwordHash string, forceChange bool) (string, error) {
	id := uuid.New().String()
	now := time.Now().Unix()
	_, err := u.db.ExecContext(ctx,
		`INSERT INTO users (id, email, password_hash, force_password_change, created_at, updated_at) VALUES (?,?,?,?,?,?)`,
		id, email, passwordHash, boolInt(forceChange), now, now,
	)
	if err != nil {
		return "", err
	}
	return id, nil
}

// GetByEmail retrieves a user by email.
func (u *UserStore) GetByEmail(ctx context.Context, email string) (*User, error) {
	return u.scan(u.db.QueryRowContext(ctx,
		`SELECT id, email, password_hash, passwordless_enabled, force_password_change, totp_enabled, disabled, pending_approval, created_at, COALESCE(display_name,''), (avatar_data IS NOT NULL AND LENGTH(avatar_data)>0), COALESCE(username,'')
		 FROM users WHERE email=? COLLATE NOCASE ORDER BY email=? DESC LIMIT 1`,
		email, email,
	))
}

// GetByID retrieves a user by ID.
func (u *UserStore) GetByID(ctx context.Context, id string) (*User, error) {
	return u.scan(u.db.QueryRowContext(ctx,
		`SELECT id, email, password_hash, passwordless_enabled, force_password_change, totp_enabled, disabled, pending_approval, created_at, COALESCE(display_name,''), (avatar_data IS NOT NULL AND LENGTH(avatar_data)>0), COALESCE(username,'')
		 FROM users WHERE id=?`,
		id,
	))
}

// List returns all users.
func (u *UserStore) List(ctx context.Context) ([]User, error) {
	rows, err := u.db.QueryContext(ctx,
		`SELECT id, email, password_hash, passwordless_enabled, force_password_change, totp_enabled, disabled, pending_approval, created_at, COALESCE(display_name,''), (avatar_data IS NOT NULL AND LENGTH(avatar_data)>0), COALESCE(username,'')
		 FROM users ORDER BY email`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		var usr User
		var ph sql.NullString
		if err := rows.Scan(&usr.ID, &usr.Email, &ph, &usr.PasswordlessEnabled, &usr.ForcePasswordChange, &usr.TOTPEnabled, &usr.Disabled, &usr.PendingApproval, &usr.CreatedAt, &usr.DisplayName, &usr.HasAvatar, &usr.Username); err != nil {
			return nil, err
		}
		usr.PasswordHash = ph.String
		users = append(users, usr)
	}
	return users, nil
}

// SetDisplayName updates a user's display name.
func (u *UserStore) SetDisplayName(ctx context.Context, userID, name string) error {
	_, err := u.db.ExecContext(ctx,
		`UPDATE users SET display_name=?, updated_at=? WHERE id=?`,
		name, time.Now().Unix(), userID,
	)
	return err
}

// SetAvatar stores a cached avatar image for a user.
func (u *UserStore) SetAvatar(ctx context.Context, userID string, data []byte, mime string) error {
	_, err := u.db.ExecContext(ctx,
		`UPDATE users SET avatar_data=?, avatar_mime=?, updated_at=? WHERE id=?`,
		data, mime, time.Now().Unix(), userID,
	)
	return err
}

// GetAvatar returns the cached avatar image for a user.
func (u *UserStore) GetAvatar(ctx context.Context, userID string) ([]byte, string) {
	var data []byte
	var mime string
	u.db.QueryRowContext(ctx, `SELECT avatar_data, avatar_mime FROM users WHERE id=?`, userID).Scan(&data, &mime)
	return data, mime
}

// SetPassword updates a user's password hash.
func (u *UserStore) SetPassword(ctx context.Context, userID, hash string, forceChange bool) error {
	_, err := u.db.ExecContext(ctx,
		`UPDATE users SET password_hash=?, force_password_change=?, updated_at=? WHERE id=?`,
		hash, boolInt(forceChange), time.Now().Unix(), userID,
	)
	return err
}

// ReplacePassword sets a new password only if the old one is still the same.
func (u *UserStore) ReplacePassword(ctx context.Context, userID, oldHash, hash string) (bool, error) {
	res, err := u.db.ExecContext(ctx,
		`UPDATE users SET password_hash=?, force_password_change=0, updated_at=? WHERE id=? AND password_hash=?`,
		hash, time.Now().Unix(), userID, oldHash,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// SetDisabled enables or disables a user.
func (u *UserStore) SetDisabled(ctx context.Context, userID string, disabled bool) error {
	_, err := u.db.ExecContext(ctx,
		`UPDATE users SET disabled=?, updated_at=? WHERE id=?`,
		boolInt(disabled), time.Now().Unix(), userID,
	)
	return err
}

// SetPasswordless toggles passwordless mode for a user.
func (u *UserStore) SetPasswordless(ctx context.Context, userID string, enabled bool) error {
	_, err := u.db.ExecContext(ctx,
		`UPDATE users SET passwordless_enabled=?, updated_at=? WHERE id=?`,
		boolInt(enabled), time.Now().Unix(), userID,
	)
	return err
}

// CreatePending creates a new user in pending-approval state (disabled=1, pending_approval=1).
func (u *UserStore) CreatePending(ctx context.Context, email, passwordHash string) (string, error) {
	id := uuid.New().String()
	now := time.Now().Unix()
	_, err := u.db.ExecContext(ctx,
		`INSERT INTO users (id, email, password_hash, disabled, pending_approval, created_at, updated_at) VALUES (?,?,?,1,1,?,?)`,
		id, email, passwordHash, now, now,
	)
	if err != nil {
		return "", err
	}
	return id, nil
}

// ListPendingApproval returns users waiting for admin approval.
func (u *UserStore) ListPendingApproval(ctx context.Context) ([]User, error) {
	rows, err := u.db.QueryContext(ctx,
		`SELECT id, email, password_hash, passwordless_enabled, force_password_change, totp_enabled, disabled, pending_approval, created_at, COALESCE(display_name,''), (avatar_data IS NOT NULL AND LENGTH(avatar_data)>0), COALESCE(username,'')
		 FROM users WHERE pending_approval=1 ORDER BY created_at ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var usr User
		var ph sql.NullString
		if err := rows.Scan(&usr.ID, &usr.Email, &ph, &usr.PasswordlessEnabled, &usr.ForcePasswordChange, &usr.TOTPEnabled, &usr.Disabled, &usr.PendingApproval, &usr.CreatedAt, &usr.DisplayName, &usr.HasAvatar, &usr.Username); err != nil {
			return nil, err
		}
		usr.PasswordHash = ph.String
		out = append(out, usr)
	}
	return out, nil
}

// Approve marks a pending user as approved and enables their account.
func (u *UserStore) Approve(ctx context.Context, userID string) error {
	_, err := u.db.ExecContext(ctx,
		`UPDATE users SET pending_approval=0, disabled=0, updated_at=? WHERE id=?`,
		time.Now().Unix(), userID,
	)
	return err
}

var userOwnedTables = []string{
	"sessions", "otps", "otp_lockouts", "totp_recovery_codes", "passkeys",
	"password_reset_tokens", "trusted_devices", "policy_members", "group_members",
	"social_accounts", "qr_login_tokens", "handoff_tokens", "app_grants", "oidc_tokens", "oidc_auth_requests",
	"app_access", "app_opens", "key_requests",
}

// Delete removes a user and every credential, session and membership tied to them.
func (u *UserStore) Delete(ctx context.Context, userID string) error {
	tx, err := u.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range userOwnedTables {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE user_id=?`, userID); err != nil {
			return err
		}
	}
	if err := releaseUsername(ctx, tx, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id=?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

const usernameHold = 30 * 24 * time.Hour

var (
	ErrUsernameInvalid = errors.New("username invalid")
	ErrUsernameTaken   = errors.New("username taken")
	ErrUsernameHeld    = errors.New("username held")
	usernamePattern    = regexp.MustCompile(`^[a-z0-9._-]{2,32}$`)
)

// SuggestUsername turns the part of an email before the @ into a valid username, or returns "".
func SuggestUsername(email string) string {
	local, _, _ := strings.Cut(strings.ToLower(email), "@")
	name := strings.Map(func(r rune) rune {
		if strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789._-", r) {
			return r
		}
		return -1
	}, local)
	if len(name) > 32 {
		name = name[:32]
	}
	if !usernamePattern.MatchString(name) {
		return ""
	}
	return name
}

// CheckUsername reports why userID may not take name, or nil. A name another person gave up stays theirs for 30 days.
func (u *UserStore) CheckUsername(ctx context.Context, userID, name string) error {
	if name == "" {
		return nil
	}
	if !usernamePattern.MatchString(name) {
		return ErrUsernameInvalid
	}
	var taken int
	u.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE username=? COLLATE NOCASE AND id!=?`, name, userID).Scan(&taken)
	if taken > 0 {
		return ErrUsernameTaken
	}
	var held int
	u.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM released_usernames WHERE username=? AND user_id!=? AND released_at>?`,
		name, userID, time.Now().Add(-usernameHold).Unix()).Scan(&held)
	if held > 0 {
		return ErrUsernameHeld
	}
	return nil
}

// SetUsername gives a user a username, or removes it when name is empty.
func (u *UserStore) SetUsername(ctx context.Context, userID, name string) error {
	if err := u.CheckUsername(ctx, userID, name); err != nil {
		return err
	}
	tx, err := u.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := releaseUsername(ctx, tx, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM released_usernames WHERE username=?`, name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET username=NULLIF(?,''), updated_at=? WHERE id=?`, name, time.Now().Unix(), userID); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return ErrUsernameTaken
		}
		return err
	}
	return tx.Commit()
}

func releaseUsername(ctx context.Context, tx *sql.Tx, userID string) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO released_usernames (username, user_id, released_at) SELECT username, id, ? FROM users WHERE id=? AND username IS NOT NULL
		 ON CONFLICT(username) DO UPDATE SET user_id=excluded.user_id, released_at=excluded.released_at`,
		time.Now().Unix(), userID)
	return err
}

func (u *UserStore) scan(row *sql.Row) (*User, error) {
	var usr User
	var ph sql.NullString
	err := row.Scan(&usr.ID, &usr.Email, &ph, &usr.PasswordlessEnabled, &usr.ForcePasswordChange, &usr.TOTPEnabled, &usr.Disabled, &usr.PendingApproval, &usr.CreatedAt, &usr.DisplayName, &usr.HasAvatar, &usr.Username)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	usr.PasswordHash = ph.String
	return &usr, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// AdminUser represents an admin account.
type AdminUser struct {
	ID           string
	Email        string
	PasswordHash string
	DisplayName  string
	CreatedAt    int64
}

// AdminStore handles admin user operations.
type AdminStore struct {
	db *sql.DB
}

// NewAdminStore creates an AdminStore.
func NewAdminStore(db *sql.DB) *AdminStore {
	return &AdminStore{db: db}
}

// Exists returns true if at least one admin account exists.
func (a *AdminStore) Exists(ctx context.Context) bool {
	var count int
	a.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&count)
	return count > 0
}

// Count returns the number of admin accounts.
func (a *AdminStore) Count(ctx context.Context) int {
	var count int
	a.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&count)
	return count
}

// Create creates a new admin account.
func (a *AdminStore) Create(ctx context.Context, email, passwordHash, displayName string) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO admin_users (id, email, password_hash, display_name, created_at) VALUES (?,?,?,?,?)`,
		uuid.New().String(), email, passwordHash, displayName, time.Now().Unix(),
	)
	return err
}

// GetByID retrieves an admin by ID.
func (a *AdminStore) GetByID(ctx context.Context, id string) (*AdminUser, error) {
	var admin AdminUser
	err := a.db.QueryRowContext(ctx,
		`SELECT id, email, password_hash, display_name, created_at FROM admin_users WHERE id=?`,
		id,
	).Scan(&admin.ID, &admin.Email, &admin.PasswordHash, &admin.DisplayName, &admin.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &admin, err
}

// GetByEmail retrieves an admin by email.
func (a *AdminStore) GetByEmail(ctx context.Context, email string) (*AdminUser, error) {
	var admin AdminUser
	err := a.db.QueryRowContext(ctx,
		`SELECT id, email, password_hash, display_name, created_at FROM admin_users WHERE email=? COLLATE NOCASE ORDER BY email=? DESC LIMIT 1`,
		email, email,
	).Scan(&admin.ID, &admin.Email, &admin.PasswordHash, &admin.DisplayName, &admin.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &admin, err
}

// List returns all admin accounts ordered by creation date.
func (a *AdminStore) List(ctx context.Context) ([]AdminUser, error) {
	rows, err := a.db.QueryContext(ctx,
		`SELECT id, email, password_hash, display_name, created_at FROM admin_users ORDER BY created_at`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminUser
	for rows.Next() {
		var admin AdminUser
		if err := rows.Scan(&admin.ID, &admin.Email, &admin.PasswordHash, &admin.DisplayName, &admin.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, admin)
	}
	return out, nil
}

// Delete removes an admin account and every session and credential tied to it.
func (a *AdminStore) Delete(ctx context.Context, id string) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range []string{"admin_sessions", "admin_pending_totp"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE admin_id=?`, id); err != nil {
			return err
		}
	}
	for _, table := range []string{"passkeys", "totp_recovery_codes", "otp_lockouts"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE user_id=?`, "admin:"+id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_users WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// HasAPIKey reports whether an admin has an API key set.
func (a *AdminStore) HasAPIKey(ctx context.Context, id string) bool {
	var key string
	a.db.QueryRowContext(ctx, `SELECT api_key FROM admin_users WHERE id=?`, id).Scan(&key)
	return key != ""
}

// SetAPIKey stores an API key for an admin.
func (a *AdminStore) SetAPIKey(ctx context.Context, id, key string) error {
	stored := ""
	if key != "" {
		stored = auth.HashToken(key)
	}
	_, err := a.db.ExecContext(ctx, `UPDATE admin_users SET api_key=? WHERE id=?`, stored, id)
	return err
}

// GetByAPIKey returns the admin ID associated with the given API key.
func (a *AdminStore) GetByAPIKey(ctx context.Context, key string) string {
	if key == "" {
		return ""
	}
	var id string
	a.db.QueryRowContext(ctx, `SELECT id FROM admin_users WHERE api_key=? AND api_key!=''`, auth.HashToken(key)).Scan(&id)
	return id
}

// AdminSessionStore manages admin sessions.
type AdminSessionStore struct {
	db *sql.DB
}

// NewAdminSessionStore creates an AdminSessionStore.
func NewAdminSessionStore(db *sql.DB) *AdminSessionStore {
	return &AdminSessionStore{db: db}
}

// Create creates an admin session and returns the session ID.
func (a *AdminSessionStore) Create(ctx context.Context, adminID string) (string, error) {
	id := uuid.New().String()
	now := time.Now()
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO admin_sessions (id, admin_id, created_at, expires_at) VALUES (?,?,?,?)`,
		auth.HashToken(id), adminID, now.Unix(), now.Add(8*time.Hour).Unix(),
	)
	return id, err
}

// Get retrieves an admin session.
func (a *AdminSessionStore) Get(ctx context.Context, id string) (string, error) {
	var adminID string
	err := a.db.QueryRowContext(ctx,
		`SELECT s.admin_id FROM admin_sessions s JOIN admin_users u ON u.id=s.admin_id WHERE s.id=? AND s.expires_at>?`,
		auth.HashToken(id), time.Now().Unix(),
	).Scan(&adminID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return adminID, err
}

// Destroy deletes an admin session.
func (a *AdminSessionStore) Destroy(ctx context.Context, id string) {
	a.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id=?`, auth.HashToken(id))
}

func (a *AdminSessionStore) CreatePending(ctx context.Context, adminID string) (string, error) {
	token, err := auth.RandomTokenExport(32)
	if err != nil {
		return "", err
	}
	now := time.Now()
	a.db.ExecContext(ctx, `DELETE FROM admin_pending_totp WHERE expires_at<=?`, now.Unix())
	_, err = a.db.ExecContext(ctx,
		`INSERT INTO admin_pending_totp (id, admin_id, expires_at) VALUES (?,?,?)`,
		auth.HashToken(token), adminID, now.Add(5*time.Minute).Unix(),
	)
	return token, err
}

func (a *AdminSessionStore) GetPending(ctx context.Context, token string) string {
	var adminID string
	a.db.QueryRowContext(ctx,
		`SELECT p.admin_id FROM admin_pending_totp p JOIN admin_users u ON u.id=p.admin_id WHERE p.id=? AND p.expires_at>?`,
		auth.HashToken(token), time.Now().Unix(),
	).Scan(&adminID)
	return adminID
}

func (a *AdminSessionStore) DestroyPending(ctx context.Context, token string) {
	a.db.ExecContext(ctx, `DELETE FROM admin_pending_totp WHERE id=?`, auth.HashToken(token))
}

// CountByAdmin returns the number of active sessions for an admin.
func (a *AdminSessionStore) CountByAdmin(ctx context.Context, adminID string) int {
	var count int
	a.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions WHERE admin_id=? AND expires_at>?`, adminID, time.Now().Unix()).Scan(&count)
	return count
}

// DestroyAllExcept removes all sessions for an admin except the given session ID.
func (a *AdminSessionStore) DestroyAllExcept(ctx context.Context, adminID, exceptID string) {
	a.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id=? AND id!=?`, adminID, auth.HashToken(exceptID))
	a.db.ExecContext(ctx, `DELETE FROM admin_pending_totp WHERE admin_id=?`, adminID)
}

// EmailVerified reports whether a user proved control of their email address.
func (u *UserStore) EmailVerified(ctx context.Context, id string) (bool, error) {
	var verified bool
	err := u.db.QueryRowContext(ctx, `SELECT email_verified FROM users WHERE id=?`, id).Scan(&verified)
	return verified, err
}

// MarkEmailVerified records that a user proved control of their email address.
func (u *UserStore) MarkEmailVerified(ctx context.Context, id string) error {
	_, err := u.db.ExecContext(ctx, `UPDATE users SET email_verified=1 WHERE id=?`, id)
	return err
}
