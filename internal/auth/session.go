package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	sessionCookieName = "gk_session"
	kindApp           = "app"
)

// SessionData holds the data stored server-side for a session.
type SessionData struct {
	UserID        string
	PendingOTP    bool
	PendingTOTP   bool
	RedirectURI   string
	OIDCRequestID string
	LoginMethod   string
	Host          string `json:",omitempty"`
}

// Parent is the session another one comes from. The new session keeps its age and cannot start once it has ended.
type Parent struct {
	ID      string
	Started time.Time
}

var ErrParentEnded = errors.New("the session it comes from has ended")

// SessionStore manages server-side sessions backed by SQLite.
type SessionStore struct {
	db           *sql.DB
	getTTL       func() time.Duration
	getMaxAge    func() time.Duration
	getAppTTL    func() time.Duration
	cookieDomain string
}

// NewSessionStore creates a SessionStore whose TTL is read on every operation.
func NewSessionStore(db *sql.DB, getTTL func() time.Duration, cookieDomain string) *SessionStore {
	return &SessionStore{db: db, getTTL: getTTL, cookieDomain: cookieDomain}
}

// SetMaxAge installs the limit after which a session ends even when it is in use. Zero means no limit.
func (s *SessionStore) SetMaxAge(fn func() time.Duration) {
	s.getMaxAge = fn
}

// SetAppTTL installs how long the mobile app stays signed in without use.
func (s *SessionStore) SetAppTTL(fn func() time.Duration) {
	s.getAppTTL = fn
}

func (s *SessionStore) ttl(kind string) time.Duration {
	if kind == kindApp && s.getAppTTL != nil {
		return s.getAppTTL()
	}
	return s.getTTL()
}

// cookieLife outlasts the server session, which ends on its own when it is idle for too long.
func (s *SessionStore) cookieLife() time.Duration {
	if limit := s.maxAge(); limit > 0 {
		return limit
	}
	return 400 * 24 * time.Hour
}

func (s *SessionStore) maxAge() time.Duration {
	if s.getMaxAge == nil {
		return 0
	}
	return s.getMaxAge()
}

// Create starts a session and sets its cookie across the configured cookie domain.
func (s *SessionStore) Create(w http.ResponseWriter, r *http.Request, data SessionData) (string, error) {
	return s.create(w, r, data, s.cookieDomain, Parent{Started: time.Now()})
}

// CreateForHost starts a session that only works on one host and counts its age from when the user signed in.
func (s *SessionStore) CreateForHost(w http.ResponseWriter, r *http.Request, data SessionData, host string, from Parent) (string, error) {
	data.Host = host
	return s.create(w, r, data, "", from)
}

// CreateFrom is Create for a sign-in that comes from another session.
func (s *SessionStore) CreateFrom(w http.ResponseWriter, r *http.Request, data SessionData, from Parent) (string, error) {
	return s.create(w, r, data, s.cookieDomain, from)
}

// CreateApp starts a session for the mobile app and returns its token, which no cookie can carry.
func (s *SessionStore) CreateApp(r *http.Request, userID string, from Parent) (string, error) {
	token, _, err := s.insert(r, SessionData{UserID: userID}, kindApp, from)
	return token, err
}

func (s *SessionStore) insert(r *http.Request, data SessionData, kind string, from Parent) (token, id string, err error) {
	token, err = randomToken(32)
	if err != nil {
		return "", "", err
	}
	id = hashToken(token)
	raw, err := json.Marshal(data)
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	expires := now.Add(s.ttl(kind))
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	ua := r.UserAgent()
	res, err := s.db.ExecContext(r.Context(),
		`INSERT INTO sessions (id, user_id, data, created_at, expires_at, last_seen, ip, user_agent, kind) SELECT ?,?,?,?,?,?,?,?,?
		 WHERE ?='' OR EXISTS (SELECT 1 FROM sessions WHERE id=? AND user_id=? AND expires_at>?)`,
		id, data.UserID, string(raw), from.Started.Unix(), expires.Unix(), now.Unix(), ip, ua, kind,
		from.ID, from.ID, data.UserID, now.Unix(),
	)
	if err != nil {
		return "", "", fmt.Errorf("create session: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return "", "", ErrParentEnded
	}
	return token, id, nil
}

func (s *SessionStore) create(w http.ResponseWriter, r *http.Request, data SessionData, domain string, from Parent) (string, error) {
	token, id, err := s.insert(r, data, "", from)
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Domain:   domain,
		Expires:  time.Now().Add(s.cookieLife()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	return id, nil
}

// Get retrieves and renews a session from the request cookie. Sessions made for another host are refused.
func (s *SessionStore) Get(r *http.Request) (*SessionData, string, error) {
	return s.GetForHost(r, "")
}

// GetForHost is Get for a request to a protected app, which may carry a session made for that app's host.
func (s *SessionStore) GetForHost(r *http.Request, host string) (*SessionData, string, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, "", nil
	}
	return s.load(r, cookie.Value, "", host)
}

// GetApp retrieves and renews the mobile app's session from its bearer token.
func (s *SessionStore) GetApp(r *http.Request) (*SessionData, string, error) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return nil, "", nil
	}
	return s.load(r, token, kindApp, "")
}

func (s *SessionStore) load(r *http.Request, token, kind, host string) (*SessionData, string, error) {
	id := hashToken(token)
	now := time.Now()
	var raw string
	var createdAt int64
	err := s.db.QueryRowContext(r.Context(),
		`SELECT data, created_at FROM sessions WHERE id=? AND expires_at>? AND kind=?`,
		id, now.Unix(), kind,
	).Scan(&raw, &createdAt)
	if err == sql.ErrNoRows {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var data SessionData
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		return nil, "", err
	}
	if data.Host != "" && data.Host != host {
		return nil, "", nil
	}
	expires := now.Add(s.ttl(kind))
	if limit := s.maxAge(); limit > 0 {
		end := time.Unix(createdAt, 0).Add(limit)
		if !now.Before(end) {
			s.db.ExecContext(r.Context(), `DELETE FROM sessions WHERE id=?`, id)
			return nil, "", nil
		}
		if end.Before(expires) {
			expires = end
		}
	}
	s.db.ExecContext(r.Context(),
		`UPDATE sessions SET last_seen=?, expires_at=? WHERE id=?`,
		now.Unix(), expires.Unix(), id,
	)
	return &data, id, nil
}

// Update overwrites the data for an existing session.
func (s *SessionStore) Update(ctx context.Context, id string, data SessionData) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE sessions SET data=?, user_id=? WHERE id=?`,
		string(raw), data.UserID, id,
	)
	return err
}

// Destroy deletes a session and clears the cookie.
func (s *SessionStore) Destroy(w http.ResponseWriter, r *http.Request, id string) {
	ctx, cancel := Finish(r.Context())
	defer cancel()
	s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id=?`, id)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
	})
}

// SessionInfo is a summary of a single session for display purposes.
type SessionInfo struct {
	ID        string
	IP        string
	Device    string
	LastSeen  time.Time
	CreatedAt time.Time
	Current   bool
}

// DeviceName describes the device behind a user agent.
func DeviceName(ua string) string { return parseDevice(ua) }

func parseDevice(ua string) string {
	browser := "Unknown"
	switch {
	case strings.HasPrefix(ua, "GateKeeperApp/"):
		browser = "GateKeeper app"
	case strings.Contains(ua, "Edg/") || strings.Contains(ua, "Edge/"):
		browser = "Edge"
	case strings.Contains(ua, "Firefox/"):
		browser = "Firefox"
	case strings.Contains(ua, "OPR/") || strings.Contains(ua, "Opera/"):
		browser = "Opera"
	case strings.Contains(ua, "Chrome/"):
		browser = "Chrome"
	case strings.Contains(ua, "Safari/"):
		browser = "Safari"
	case strings.Contains(ua, "curl/"):
		browser = "curl"
	}
	os := "Unknown"
	switch {
	case strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPad"):
		os = "iOS"
	case strings.Contains(ua, "Android"):
		os = "Android"
	case strings.Contains(ua, "Windows"):
		os = "Windows"
	case strings.Contains(ua, "Macintosh") || strings.Contains(ua, "Mac OS X"):
		os = "macOS"
	case strings.Contains(ua, "Linux"):
		os = "Linux"
	}
	if ua == "" {
		return "Unknown device"
	}
	return browser + " · " + os
}

// ListUserSessions returns all active sessions for a user, marking the current one.
func (s *SessionStore) ListUserSessions(ctx context.Context, userID, currentID string) ([]SessionInfo, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, ip, user_agent, last_seen, created_at FROM sessions WHERE user_id=? AND expires_at>? ORDER BY last_seen DESC`,
		userID, time.Now().Unix(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionInfo
	for rows.Next() {
		var si SessionInfo
		var ua string
		var lastSeen, createdAt int64
		if err := rows.Scan(&si.ID, &si.IP, &ua, &lastSeen, &createdAt); err != nil {
			continue
		}
		si.Device = parseDevice(ua)
		si.LastSeen = time.Unix(lastSeen, 0)
		si.CreatedAt = time.Unix(createdAt, 0)
		si.Current = si.ID == currentID
		out = append(out, si)
	}
	return out, nil
}

// Finish returns a context for work that must be done even when the visitor goes away.
func Finish(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
}

// RevokeSession deletes a single session belonging to a user.
func (s *SessionStore) RevokeSession(ctx context.Context, userID, sessionID string) error {
	ctx, cancel := Finish(ctx)
	defer cancel()
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id=? AND user_id=?`, sessionID, userID)
	return err
}

// RevokeUser deletes all sessions for a user except the given one, and every unused way to start another.
func (s *SessionStore) RevokeUser(ctx context.Context, userID, exceptID string) error {
	ctx, cancel := Finish(ctx)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`DELETE FROM handoff_tokens WHERE user_id=?`,
		`DELETE FROM qr_login_tokens WHERE user_id=?`,
		`DELETE FROM app_grants WHERE user_id=?`,
	} {
		if _, err := tx.ExecContext(ctx, q, userID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=? AND id!=?`, userID, exceptID); err != nil {
		return err
	}
	return tx.Commit()
}

// RevokeAll deletes every session for a user.
func (s *SessionStore) RevokeAll(ctx context.Context, userID string) error {
	return s.RevokeUser(ctx, userID, "")
}

// CleanExpired removes expired sessions.
func (s *SessionStore) CleanExpired(ctx context.Context) {
	s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at<?`, time.Now().Unix())
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// RandomTokenExport generates a random hex token of n bytes for use by other packages.
func RandomTokenExport(n int) (string, error) {
	return randomToken(n)
}
