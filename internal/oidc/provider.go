package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/appicon"
	"github.com/chr0nzz/gatekeeper/internal/auth"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const (
	keyRotationDays = 30
	accessTokenTTL  = 15 * time.Minute
	refreshTokenTTL = 24 * time.Hour * 30

	signingKeyTTL = keyRotationDays * 24 * time.Hour

	retiredKeyRetention = 48 * time.Hour
)

// Storage implements op.Storage for GateKeeper.
type Storage struct {
	db     *sql.DB
	issuer string
	key    []byte

	refreshLife func() time.Duration
}

// NewStorage creates an OIDC Storage. The key encrypts client secrets and signing keys.
func NewStorage(db *sql.DB, issuer string, key []byte) *Storage {
	return &Storage{db: db, issuer: issuer, key: key}
}

// SetRefreshLife installs the longest time an app may renew its tokens after a sign-in. Zero means the normal 30 days.
func (s *Storage) SetRefreshLife(fn func() time.Duration) {
	s.refreshLife = fn
}

func (s *Storage) refreshExpiry(now time.Time) time.Time {
	life := refreshTokenTTL
	if s.refreshLife != nil {
		if limit := s.refreshLife(); limit > 0 && limit < life {
			life = limit
		}
	}
	return now.Add(life)
}

func (s *Storage) parseKey(stored string) (*rsa.PrivateKey, error) {
	privPEM, err := auth.Unseal(stored, s.key)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(privPEM))
	if block == nil {
		return nil, errors.New("signing key is not readable")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// EnsureSigningKey creates a signing key if none exists.
func (s *Storage) EnsureSigningKey(ctx context.Context) error {
	var count int
	s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_signing_keys WHERE rotated_at IS NULL`).Scan(&count)
	if count > 0 {
		if _, _, err := s.loadCurrentKey(ctx); err == nil {
			return nil
		}
		slog.Warn("the signing key cannot be read with this SECRET_KEY, making a new one")
	}
	return s.rotateKey(ctx)
}

func (s *Storage) rotateKey(ctx context.Context) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	priv := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	sealed, err := auth.Seal(string(priv), s.key)
	if err != nil {
		return err
	}
	id := uuid.New().String()
	now := time.Now()
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO oidc_signing_keys (id, private_key, algorithm, created_at) VALUES (?,?,?,?)`,
		id, sealed, "RS256", now.Unix(),
	); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE oidc_signing_keys SET rotated_at=? WHERE rotated_at IS NULL AND id!=?`,
		now.Unix(), id,
	)
	return err
}

// SigningKeyStatus describes the signing key currently issuing tokens.
type SigningKeyStatus struct {
	Algorithm string
	CreatedAt time.Time
	RotatesAt time.Time
	Retired   int
}

// SigningKeyStatus reports when the active key was created and when it is next due to rotate.
func (s *Storage) SigningKeyStatus(ctx context.Context) (*SigningKeyStatus, error) {
	var createdAt int64
	var algorithm string
	err := s.db.QueryRowContext(ctx,
		`SELECT algorithm, created_at FROM oidc_signing_keys WHERE rotated_at IS NULL ORDER BY created_at DESC LIMIT 1`,
	).Scan(&algorithm, &createdAt)
	if err != nil {
		return nil, err
	}
	var retired int
	s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM oidc_signing_keys WHERE rotated_at IS NOT NULL`,
	).Scan(&retired)
	created := time.Unix(createdAt, 0)
	return &SigningKeyStatus{
		Algorithm: algorithm,
		CreatedAt: created,
		RotatesAt: created.Add(signingKeyTTL),
		Retired:   retired,
	}, nil
}

// RotateSigningKeyIfDue replaces the signing key when it reaches its maximum age.
func (s *Storage) RotateSigningKeyIfDue(ctx context.Context) (bool, error) {
	s.db.ExecContext(ctx,
		`DELETE FROM oidc_signing_keys WHERE rotated_at IS NOT NULL AND rotated_at<?`,
		time.Now().Add(-retiredKeyRetention).Unix(),
	)
	status, err := s.SigningKeyStatus(ctx)
	if err != nil {
		return false, err
	}
	if time.Now().Before(status.RotatesAt) {
		return false, nil
	}
	if err := s.rotateKey(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Storage) loadCurrentKey(ctx context.Context) (*rsa.PrivateKey, string, error) {
	var id, privPEM string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, private_key FROM oidc_signing_keys WHERE rotated_at IS NULL ORDER BY created_at DESC LIMIT 1`,
	).Scan(&id, &privPEM)
	if err == sql.ErrNoRows {
		return nil, "", errors.New("no signing key")
	}
	if err != nil {
		return nil, "", err
	}
	key, err := s.parseKey(privPEM)
	return key, id, err
}

// ErrAuthRequest is returned for an authorization request that is gone, used, or from another browser.
var ErrAuthRequest = errors.New("auth request not found or expired")

// AuthRequestDone marks an auth request as completed by a user login in the browser that started it.
func (s *Storage) AuthRequestDone(ctx context.Context, id, userID, browser string) error {
	return changeAuthRequest(ctx, s.db,
		`UPDATE oidc_auth_requests SET done=1, user_id=? WHERE id=? AND browser=? AND browser!='' AND code IS NULL AND expires_at>?`,
		userID, id, browser, time.Now().Unix(),
	)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func changeAuthRequest(ctx context.Context, db execer, query string, args ...any) error {
	res, err := db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrAuthRequest
	}
	return nil
}

// CreateAuthRequest stores a new authorization request.
func (s *Storage) CreateAuthRequest(ctx context.Context, req *oidc.AuthRequest, _ string) (op.AuthRequest, error) {
	id := uuid.New().String()
	scopes, _ := json.Marshal([]string(req.Scopes))
	now := time.Now()
	browser, _ := ctx.Value(browserKey{}).(string)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO oidc_auth_requests
		 (id, client_id, browser, redirect_uri, state, nonce, scopes, code_challenge, code_challenge_method, response_type, created_at, expires_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, req.ClientID, nullableStr(browser), req.RedirectURI, req.State, req.Nonce,
		string(scopes), req.CodeChallenge, req.CodeChallengeMethod,
		string(req.ResponseType), now.Unix(), now.Add(10*time.Minute).Unix(),
	)
	if err != nil {
		return nil, err
	}
	return s.AuthRequestByID(ctx, id)
}

const authRequestColumns = `id, client_id, user_id, redirect_uri, state, nonce, scopes, code_challenge, code_challenge_method, response_type, done`

// AuthRequestByID retrieves an authorization request by ID, only for its own browser when the context names one.
func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	browser, bound := ctx.Value(browserKey{}).(string)
	req, err := scanAuthRequest(s.db.QueryRowContext(ctx,
		`SELECT `+authRequestColumns+` FROM oidc_auth_requests WHERE id=? AND expires_at>? AND (?=0 OR browser=?)`,
		id, time.Now().Unix(), bound, browser,
	))
	if err != nil {
		return nil, err
	}
	return req, nil
}

// AuthRequestByCode finds the request of an issued code, for a user who may still use the client.
func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	hash := auth.HashToken(code)
	req, err := scanAuthRequest(s.db.QueryRowContext(ctx,
		`SELECT `+authRequestColumns+` FROM oidc_auth_requests WHERE code=? AND done=1 AND expires_at>?
		   AND EXISTS (SELECT 1 FROM users u WHERE u.id=user_id AND u.disabled=0)
		   AND NOT EXISTS (SELECT 1 FROM oidc_clients c WHERE c.client_id=oidc_auth_requests.client_id AND c.policy_id!=''
		     AND NOT EXISTS (SELECT 1 FROM policy_members pm WHERE pm.policy_id=c.policy_id AND pm.user_id=oidc_auth_requests.user_id))`,
		hash, time.Now().Unix(),
	))
	if err != nil {
		return nil, err
	}
	req.code = hash
	return req, nil
}

func scanAuthRequest(row *sql.Row) (*authRequest, error) {
	var r authRequest
	var scopesRaw string
	var userID sql.NullString
	err := row.Scan(&r.id, &r.clientID, &userID, &r.redirectURI, &r.state, &r.nonce,
		&scopesRaw, &r.codeChallenge, &r.codeChallengeMethod, &r.responseType, &r.done)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAuthRequest
	}
	if err != nil {
		return nil, err
	}
	r.userID = userID.String
	json.Unmarshal([]byte(scopesRaw), &r.scopes)
	return &r, nil
}

// SaveAuthCode stores the authorization code of a completed auth request.
func (s *Storage) SaveAuthCode(ctx context.Context, id, code string) error {
	return changeAuthRequest(ctx, s.db,
		`UPDATE oidc_auth_requests SET code=? WHERE id=? AND done=1 AND code IS NULL`,
		auth.HashToken(code), id,
	)
}

// DeleteAuthRequest removes an auth request after code exchange.
func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM oidc_auth_requests WHERE id=?`, id)
	return err
}

// CreateAccessToken issues an access token.
func (s *Storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer tx.Rollback()
	token, expires, err := s.createAccessToken(ctx, tx, req)
	if err != nil {
		return "", time.Time{}, err
	}
	return token, expires, tx.Commit()
}

func (s *Storage) createAccessToken(ctx context.Context, tx *sql.Tx, req op.TokenRequest) (string, time.Time, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now()
	expires := now.Add(accessTokenTTL)
	id := uuid.New().String()

	var clientID, userID, authReqID string
	var scopes []byte
	authTime := now
	switch r := req.(type) {
	case *authRequest:
		if r.code != "" {
			if err := changeAuthRequest(ctx, tx, `DELETE FROM oidc_auth_requests WHERE id=? AND code=?`, r.id, r.code); err != nil {
				return "", time.Time{}, oidc.ErrInvalidGrant().WithParent(err)
			}
		}
		clientID = r.clientID
		userID = r.userID
		authReqID = r.id
		authTime = r.GetAuthTime()
		scopes, _ = json.Marshal(r.scopes)
	case *credentialsRequest:
		clientID = r.clientID
		authReqID = uuid.New().String()
		scopes, _ = json.Marshal(r.scopes)
	default:
		return "", time.Time{}, errors.New("invalid request type")
	}

	_, err = tx.ExecContext(ctx,
		`INSERT INTO oidc_tokens (id, auth_request_id, client_id, user_id, access_token, scopes, created_at, access_expires, auth_time)
		 VALUES (?,?,?,?,?,?,?,?,?)`,
		id, authReqID, clientID, nullableStr(userID), auth.HashToken(token), string(scopes), now.Unix(), expires.Unix(), authTime.Unix(),
	)
	return token, expires, err
}

// CreateAccessAndRefreshTokens issues both tokens, consuming the presented refresh token so it is single-use.
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
	now := time.Now()
	ends := s.refreshExpiry(now).Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", time.Time{}, err
	}
	defer tx.Rollback()
	if currentRefreshToken != "" {
		var limit int64
		err := tx.QueryRowContext(ctx,
			`DELETE FROM oidc_tokens WHERE refresh_token=? AND refresh_expires>? RETURNING refresh_expires`,
			auth.HashToken(currentRefreshToken), now.Unix(),
		).Scan(&limit)
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", time.Time{}, oidc.ErrInvalidGrant()
		}
		if err != nil {
			return "", "", time.Time{}, err
		}
		ends = min(ends, limit)
	}
	access, expires, err := s.createAccessToken(ctx, tx, req)
	if err != nil {
		return "", "", time.Time{}, err
	}
	refresh, err := randomToken(32)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE oidc_tokens SET refresh_token=?, refresh_expires=? WHERE access_token=?`,
		auth.HashToken(refresh), ends, auth.HashToken(access),
	); err != nil {
		return "", "", time.Time{}, err
	}
	return access, refresh, expires, tx.Commit()
}

// TokenRequestByRefreshToken retrieves a token request from a refresh token owned by an enabled user.
func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	var r authRequest
	var authTime int64
	var scopesRaw string
	now := time.Now()
	err := s.db.QueryRowContext(ctx,
		`SELECT t.auth_request_id, t.client_id, t.user_id, t.scopes, t.auth_time FROM oidc_tokens t
		 JOIN users u ON u.id = t.user_id
		 WHERE t.refresh_token=? AND t.refresh_expires>? AND u.disabled=0
		   AND NOT EXISTS (SELECT 1 FROM oidc_clients c WHERE c.client_id=t.client_id AND c.policy_id!=''
		     AND NOT EXISTS (SELECT 1 FROM policy_members pm WHERE pm.policy_id=c.policy_id AND pm.user_id=t.user_id))`,
		auth.HashToken(refreshToken), now.Unix(),
	).Scan(&r.id, &r.clientID, &r.userID, &scopesRaw, &authTime)
	if err == sql.ErrNoRows {
		return nil, errors.New("invalid refresh token")
	}
	if err != nil {
		return nil, err
	}
	json.Unmarshal([]byte(scopesRaw), &r.scopes)
	r.done = true
	r.responseType = string(oidc.ResponseTypeCode)
	r.authTime = time.Unix(authTime, 0)
	r.refresh = true
	return &r, nil
}

// TerminateSession revokes all tokens for a user+client pair.
func (s *Storage) TerminateSession(ctx context.Context, userID, clientID string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM oidc_tokens WHERE user_id=? AND client_id=?`,
		userID, clientID,
	)
	return err
}

func (s *Storage) RevokeUserTokens(ctx context.Context, userID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM oidc_auth_requests WHERE user_id=?`, userID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM oidc_tokens WHERE user_id=?`, userID)
	return err
}

func (s *Storage) RevokeTokensOutsidePolicy(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM oidc_tokens WHERE user_id IS NOT NULL AND EXISTS (
		   SELECT 1 FROM oidc_clients c WHERE c.client_id=oidc_tokens.client_id AND c.policy_id!=''
		     AND NOT EXISTS (SELECT 1 FROM policy_members pm WHERE pm.policy_id=c.policy_id AND pm.user_id=oidc_tokens.user_id))`)
	return err
}

// RevokeToken revokes an access or refresh token.
func (s *Storage) RevokeToken(ctx context.Context, tokenOrID string, userID string, clientID string) *oidc.Error {
	s.db.ExecContext(ctx,
		`DELETE FROM oidc_tokens WHERE (access_token=? OR refresh_token=? OR id=?) AND client_id=?`,
		auth.HashToken(tokenOrID), auth.HashToken(tokenOrID), tokenOrID, clientID,
	)
	return nil
}

// GetRefreshTokenInfo retrieves refresh token metadata.
func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID string, token string) (string, string, error) {
	var userID, tokenID string
	err := s.db.QueryRowContext(ctx,
		`SELECT user_id, id FROM oidc_tokens WHERE refresh_token=? AND client_id=?`,
		auth.HashToken(token), clientID,
	).Scan(&userID, &tokenID)
	if errors.Is(err, sql.ErrNoRows) {
		err = op.ErrInvalidRefreshToken
	}
	return userID, tokenID, err
}

// SigningKey returns the current active signing key.
func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	key, id, err := s.loadCurrentKey(ctx)
	if err != nil {
		return nil, err
	}
	return &signingKey{id: id, key: key}, nil
}

// SignatureAlgorithms returns the supported signing algorithms.
func (s *Storage) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

// KeySet returns all public keys for token verification.
func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, private_key FROM oidc_signing_keys ORDER BY created_at DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []op.Key
	for rows.Next() {
		var id, privPEM string
		if err := rows.Scan(&id, &privPEM); err != nil {
			continue
		}
		k, err := s.parseKey(privPEM)
		if err != nil {
			continue
		}
		keys = append(keys, &publicKey{id: id, key: &k.PublicKey})
	}
	return keys, nil
}

// GetClientByClientID returns an OIDC client.
func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	var c OIDCClient
	err := s.db.QueryRowContext(ctx,
		`SELECT client_id, client_secret, redirect_uris, name, credentials_scopes FROM oidc_clients WHERE client_id=?`,
		clientID,
	).Scan(&c.clientID, &c.secret, &c.redirectURIsRaw, &c.name, &c.credentialsScopes)
	if err == sql.ErrNoRows {
		return nil, errors.New("client not found")
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ClientCredentials validates client credentials for the client_credentials grant.
func (s *Storage) ClientCredentials(ctx context.Context, clientID, clientSecret string) (op.Client, error) {
	var c OIDCClient
	err := s.db.QueryRowContext(ctx,
		`SELECT client_id, client_secret, redirect_uris, name, credentials_scopes FROM oidc_clients WHERE client_id=?`,
		clientID,
	).Scan(&c.clientID, &c.secret, &c.redirectURIsRaw, &c.name, &c.credentialsScopes)
	if err == sql.ErrNoRows {
		return nil, errors.New("client not found")
	}
	if err != nil {
		return nil, err
	}
	if !s.secretMatches(c.secret, clientSecret) {
		return nil, errors.New("invalid client secret")
	}
	if c.credentialsScopes == "" {
		return nil, errors.New("client credentials not enabled for this client")
	}
	return &c, nil
}

// ClientCredentialsTokenRequest builds a token request for the client_credentials grant.
func (s *Storage) ClientCredentialsTokenRequest(ctx context.Context, clientID string, scopes []string) (op.TokenRequest, error) {
	var credScopes string
	s.db.QueryRowContext(ctx, `SELECT credentials_scopes FROM oidc_clients WHERE client_id=?`, clientID).Scan(&credScopes)
	allowed := strings.Fields(credScopes)
	allowedSet := make(map[string]bool, len(allowed))
	for _, sc := range allowed {
		allowedSet[sc] = true
	}
	var granted []string
	for _, sc := range scopes {
		if allowedSet[sc] {
			granted = append(granted, sc)
		}
	}
	if len(scopes) == 0 {
		granted = allowed
	}
	return &credentialsRequest{clientID: clientID, scopes: granted}, nil
}

func (s *Storage) secretMatches(stored, given string) bool {
	secret, err := auth.Unseal(stored, s.key)
	if err != nil {
		slog.Error("decrypt client secret failed", "err", err)
		return false
	}
	return subtle.ConstantTimeCompare([]byte(secret), []byte(given)) == 1
}

// AuthorizeClientIDSecret validates client credentials.
func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	var stored string
	err := s.db.QueryRowContext(ctx,
		`SELECT client_secret FROM oidc_clients WHERE client_id=?`,
		clientID,
	).Scan(&stored)
	if err == sql.ErrNoRows {
		return errors.New("client not found")
	}
	if err != nil {
		return err
	}
	if !s.secretMatches(stored, clientSecret) {
		return errors.New("invalid client secret")
	}
	return nil
}

// SetUserinfoFromScopes keeps the subject of an ID token. Everything else comes from the userinfo endpoint.
func (s *Storage) SetUserinfoFromScopes(ctx context.Context, userinfo *oidc.UserInfo, userID, clientID string, scopes []string) error {
	userinfo.Subject = userID
	return nil
}

// SetUserinfoFromToken populates userinfo from an access token.
func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, tokenID, subject, origin string) error {
	tok, err := s.activeAccessToken(ctx, tokenID, subject)
	if err != nil {
		return err
	}
	userinfo.Subject = subject
	if len(tok.scopes) == 0 || hasScope(tok.scopes, oidc.ScopeEmail) {
		userinfo.UserInfoEmail = oidc.UserInfoEmail{Email: tok.email, EmailVerified: oidc.Bool(tok.emailVerified)}
	}
	if len(tok.scopes) == 0 || hasScope(tok.scopes, oidc.ScopeProfile) {
		userinfo.UserInfoProfile = oidc.UserInfoProfile{PreferredUsername: tok.email}
	}
	userinfo.Claims = s.userGroupClaims(ctx, subject)
	return nil
}

// accessToken is a stored access token joined with its (enabled) owner.
type accessToken struct {
	clientID      string
	scopes        []string
	createdAt     time.Time
	expiresAt     time.Time
	email         string
	emailVerified bool
}

// activeAccessToken loads a stored, unexpired access token owned by subject: an enabled user, or the client for a machine token.
func (s *Storage) activeAccessToken(ctx context.Context, tokenID, subject string) (*accessToken, error) {
	var tok accessToken
	var scopesRaw string
	var created, expires int64
	var verified int
	err := s.db.QueryRowContext(ctx,
		`SELECT t.client_id, t.scopes, t.created_at, t.access_expires, COALESCE(u.email, ''), COALESCE(u.email_verified, 0)
		 FROM oidc_tokens t JOIN oidc_clients c ON c.client_id = t.client_id LEFT JOIN users u ON u.id = t.user_id
		 WHERE (t.id=? OR t.access_token=?) AND t.access_expires>?
		   AND ((t.user_id=? AND u.disabled=0) OR (t.user_id IS NULL AND t.client_id=?))`,
		tokenID, auth.HashToken(tokenID), time.Now().Unix(), subject, subject,
	).Scan(&tok.clientID, &scopesRaw, &created, &expires, &tok.email, &verified)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("invalid access token")
	}
	if err != nil {
		return nil, err
	}
	json.Unmarshal([]byte(scopesRaw), &tok.scopes)
	tok.createdAt = time.Unix(created, 0)
	tok.expiresAt = time.Unix(expires, 0)
	tok.emailVerified = verified == 1
	return &tok, nil
}

func (s *Storage) emailVerified(ctx context.Context, userID string) bool {
	var v int
	s.db.QueryRowContext(ctx, `SELECT email_verified FROM users WHERE id=?`, userID).Scan(&v)
	return v == 1
}

func hasScope(scopes []string, want string) bool {
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}

// SetIntrospectionFromToken implements token introspection. An error reports the token as inactive, nil as active.
func (s *Storage) SetIntrospectionFromToken(ctx context.Context, resp *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	tok, err := s.activeAccessToken(ctx, tokenID, subject)
	if err != nil {
		return err
	}
	resp.Active = true
	resp.Scope = tok.scopes
	resp.ClientID = tok.clientID
	resp.TokenType = oidc.BearerToken
	resp.Expiration = oidc.FromTime(tok.expiresAt)
	resp.IssuedAt = oidc.FromTime(tok.createdAt)
	resp.Subject = subject
	resp.Audience = oidc.Audience{tok.clientID}
	resp.Issuer = s.issuer
	resp.Username = tok.email
	if len(tok.scopes) == 0 || hasScope(tok.scopes, oidc.ScopeEmail) {
		resp.UserInfoEmail = oidc.UserInfoEmail{Email: tok.email, EmailVerified: oidc.Bool(tok.emailVerified)}
	}
	if len(tok.scopes) == 0 || hasScope(tok.scopes, oidc.ScopeProfile) {
		resp.UserInfoProfile = oidc.UserInfoProfile{PreferredUsername: tok.email}
	}
	return nil
}

// GetPrivateClaimsFromScopes adds group membership and per-client custom claims.
func (s *Storage) GetPrivateClaimsFromScopes(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT gr.name FROM groups gr
		 INNER JOIN group_members gm ON gm.group_id = gr.id
		 WHERE gm.user_id=?
		 ORDER BY gr.name`,
		userID,
	)
	if err != nil {
		return nil, nil
	}
	defer rows.Close()
	var groups []string
	for rows.Next() {
		var name string
		rows.Scan(&name)
		groups = append(groups, name)
	}
	if len(groups) == 0 {
		groups = []string{}
	}

	claims := map[string]any{"groups": groups}

	crows, err := s.db.QueryContext(ctx,
		`SELECT claim_key, value_source FROM client_claims WHERE client_id=?`,
		clientID,
	)
	if err != nil {
		return claims, nil
	}
	defer crows.Close()

	var needUser bool
	type pending struct{ key, source string }
	var pendings []pending
	for crows.Next() {
		var key, source string
		crows.Scan(&key, &source)
		pendings = append(pendings, pending{key, source})
		if source == "user.email" || source == "user.display_name" {
			needUser = true
		}
	}

	var userEmail, userDisplayName string
	if needUser && userID != "" {
		s.db.QueryRowContext(ctx, `SELECT COALESCE(email,''), COALESCE(display_name,'') FROM users WHERE id=?`, userID).
			Scan(&userEmail, &userDisplayName)
	}

	for _, p := range pendings {
		switch p.source {
		case "user.id":
			claims[p.key] = userID
		case "user.email":
			claims[p.key] = userEmail
		case "user.display_name":
			claims[p.key] = userDisplayName
		case "groups":
			claims[p.key] = groups
		default:
			if strings.HasPrefix(p.source, "literal:") {
				claims[p.key] = p.source[len("literal:"):]
			}
		}
	}

	return claims, nil
}

// GetKeyByIDAndClientID retrieves a signing key by ID.
func (s *Storage) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	var privPEM string
	err := s.db.QueryRowContext(ctx,
		`SELECT private_key FROM oidc_signing_keys WHERE id=?`,
		keyID,
	).Scan(&privPEM)
	if err != nil {
		return nil, err
	}
	key, err := s.parseKey(privPEM)
	if err != nil {
		return nil, err
	}
	return &jose.JSONWebKey{Key: key, KeyID: keyID, Algorithm: "RS256", Use: "sig"}, nil
}

// ValidateJWTProfileScopes validates scopes for JWT profile.
func (s *Storage) ValidateJWTProfileScopes(ctx context.Context, userID string, scopes []string) ([]string, error) {
	return scopes, nil
}

// Health returns nil if the storage is healthy.
func (s *Storage) Health(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// ListClients lists all OIDC clients.
func (s *Storage) ListClients(ctx context.Context) ([]ClientRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT client_id, name, icon_url, (icon_data IS NOT NULL AND LENGTH(icon_data)>0), redirect_uris, credentials_scopes, created_at FROM oidc_clients ORDER BY name`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientRecord
	for rows.Next() {
		var c ClientRecord
		if err := rows.Scan(&c.ClientID, &c.Name, &c.IconURL, &c.HasIcon, &c.RedirectURIsRaw, &c.CredentialsScopes, &c.CreatedAt); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(c.RedirectURIsRaw), &c.RedirectURIs)
		out = append(out, c)
	}
	return out, nil
}

// CreateClient registers a new OIDC client.
func (s *Storage) CreateClient(ctx context.Context, clientID, secret, name, iconURL, credentialsScopes string, redirectURIs []string) error {
	raw, _ := json.Marshal(redirectURIs)
	var iconData []byte
	var iconMime string
	if iconURL != "" {
		iconData, iconMime, _ = appicon.Fetch(ctx, iconURL)
	}
	sealed, err := auth.Seal(secret, s.key)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO oidc_clients (id, client_id, client_secret, redirect_uris, name, icon_url, icon_data, icon_mime, credentials_scopes, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		uuid.New().String(), clientID, sealed, string(raw), name, iconURL, iconData, iconMime, credentialsScopes, time.Now().Unix(),
	)
	return err
}

// ServeIcon writes the cached icon for a client to the response, or 404 if none.
func (s *Storage) ServeIcon(w http.ResponseWriter, r *http.Request, clientID string) {
	var data []byte
	var mime string
	s.db.QueryRowContext(r.Context(), `SELECT icon_data, icon_mime FROM oidc_clients WHERE client_id=?`, clientID).Scan(&data, &mime)
	appicon.Serve(w, r, data, mime)
}

// HasIcon returns true if a client has a cached icon.
func (s *Storage) HasIcon(ctx context.Context, clientID string) bool {
	var n int
	s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_clients WHERE client_id=? AND icon_data IS NOT NULL AND LENGTH(icon_data)>0`, clientID).Scan(&n)
	return n > 0
}

// DeleteClient removes an OIDC client.
func (s *Storage) DeleteClient(ctx context.Context, clientID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`DELETE FROM app_access WHERE app_key='oidc:'||?`,
		`DELETE FROM key_requests WHERE app_key='oidc:'||?`,
		`DELETE FROM oidc_tokens WHERE client_id=?`,
		`DELETE FROM oidc_auth_requests WHERE client_id=?`,
		`DELETE FROM client_claims WHERE client_id=?`,
		`DELETE FROM oidc_clients WHERE client_id=?`,
	} {
		if _, err := tx.ExecContext(ctx, q, clientID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpdateClient updates a client's name, redirect URIs, credentials scopes, and optionally its secret.
func (s *Storage) UpdateClient(ctx context.Context, clientID, name, newSecret, credentialsScopes string, redirectURIs []string) error {
	raw, _ := json.Marshal(redirectURIs)
	sealed, err := auth.Seal(newSecret, s.key)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE oidc_clients SET name=?, redirect_uris=?, credentials_scopes=?, client_secret=CASE WHEN ?='' THEN client_secret ELSE ? END WHERE client_id=?`,
		name, string(raw), credentialsScopes, sealed, sealed, clientID,
	)
	return err
}

// OIDCClient is a registered OIDC application.
type OIDCClient struct {
	clientID          string
	secret            string
	redirectURIsRaw   string
	name              string
	credentialsScopes string
}

func (c *OIDCClient) GetID() string { return c.clientID }
func (c *OIDCClient) RedirectURIs() []string {
	var uris []string
	json.Unmarshal([]byte(c.redirectURIsRaw), &uris)
	return uris
}
func (c *OIDCClient) PostLogoutRedirectURIs() []string { return nil }

// ApplicationType reports a client as native when it uses a custom scheme.
func (c *OIDCClient) ApplicationType() op.ApplicationType {
	for _, uri := range c.RedirectURIs() {
		if hasCustomScheme(uri) {
			return op.ApplicationTypeNative
		}
	}
	return op.ApplicationTypeWeb
}

// DevMode relaxes redirect URI transport rules for native clients.
func (c *OIDCClient) DevMode() bool {
	for _, uri := range c.RedirectURIs() {
		if isPlainHTTP(uri) && !isLoopbackURI(uri) {
			return true
		}
	}
	return false
}

func (c *OIDCClient) AuthMethod() oidc.AuthMethod { return oidc.AuthMethodBasic }
func (c *OIDCClient) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}
func (c *OIDCClient) GrantTypes() []oidc.GrantType {
	grants := []oidc.GrantType{oidc.GrantTypeCode}
	if c.secret != "" {
		grants = append(grants, oidc.GrantTypeRefreshToken)
	}
	if c.credentialsScopes != "" {
		grants = append(grants, oidc.GrantTypeClientCredentials)
	}
	return grants
}
func (c *OIDCClient) LoginURL(id string) string            { return "/login?oidc_request=" + id }
func (c *OIDCClient) AccessTokenType() op.AccessTokenType  { return op.AccessTokenTypeBearer }
func (c *OIDCClient) IDTokenLifetime() time.Duration       { return accessTokenTTL }
func (c *OIDCClient) ClockSkew() time.Duration             { return 0 }
func (c *OIDCClient) IDTokenUserinfoClaimsAssertion() bool { return false }
func (c *OIDCClient) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (c *OIDCClient) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (c *OIDCClient) IsScopeAllowed(scope string) bool {
	return scope == "openid" || scope == "profile" || scope == "email" || scope == "offline_access"
}

type credentialsRequest struct {
	clientID string
	scopes   []string
}

func (r *credentialsRequest) GetSubject() string    { return r.clientID }
func (r *credentialsRequest) GetAudience() []string { return []string{r.clientID} }
func (r *credentialsRequest) GetScopes() []string   { return r.scopes }

type authRequest struct {
	id                  string
	clientID            string
	userID              string
	redirectURI         string
	state               string
	nonce               string
	scopes              []string
	codeChallenge       string
	codeChallengeMethod string
	responseType        string
	done                bool
	code                string
	authTime            time.Time
	refresh             bool
}

func (r *authRequest) GetID() string       { return r.id }
func (r *authRequest) GetACR() string      { return "" }
func (r *authRequest) GetAMR() []string    { return nil }
func (r *authRequest) GetClientID() string { return r.clientID }
func (r *authRequest) GetCodeChallenge() *oidc.CodeChallenge {
	if r.codeChallenge == "" {
		return nil
	}
	return &oidc.CodeChallenge{Challenge: r.codeChallenge, Method: oidc.CodeChallengeMethod(r.codeChallengeMethod)}
}
func (r *authRequest) GetNonce() string                   { return r.nonce }
func (r *authRequest) GetRedirectURI() string             { return r.redirectURI }
func (r *authRequest) GetResponseType() oidc.ResponseType { return oidc.ResponseType(r.responseType) }
func (r *authRequest) GetResponseMode() oidc.ResponseMode { return "" }
func (r *authRequest) GetScopes() []string                { return r.scopes }
func (r *authRequest) GetState() string                   { return r.state }
func (r *authRequest) GetSubject() string                 { return r.userID }
func (r *authRequest) Done() bool                         { return r.done }
func (r *authRequest) GetAudience() []string              { return []string{r.clientID} }
func (r *authRequest) GetAuthTime() time.Time {
	if r.authTime.IsZero() {
		return time.Now()
	}
	return r.authTime
}
func (r *authRequest) GetClientSecret() string { return "" }
func (r *authRequest) SetCurrentScopes(scopes []string) {
	if r.refresh && !hasScope(scopes, oidc.ScopeOfflineAccess) {
		scopes = append(scopes, oidc.ScopeOfflineAccess)
	}
	r.scopes = scopes
}
func (r *authRequest) GetCurrentScopes() []string { return r.scopes }

type signingKey struct {
	id  string
	key *rsa.PrivateKey
}

func (k *signingKey) ID() string                                  { return k.id }
func (k *signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.RS256 }
func (k *signingKey) Algorithm() jose.SignatureAlgorithm          { return jose.RS256 }
func (k *signingKey) Use() string                                 { return "sig" }
func (k *signingKey) Key() any                                    { return k.key }

type publicKey struct {
	id  string
	key *rsa.PublicKey
}

func (k *publicKey) ID() string                         { return k.id }
func (k *publicKey) Algorithm() jose.SignatureAlgorithm { return jose.RS256 }
func (k *publicKey) Use() string                        { return "sig" }
func (k *publicKey) Key() any                           { return k.key }

// ClientRecord holds OIDC client data for display.
type ClientRecord struct {
	ClientID          string
	Name              string
	IconURL           string
	HasIcon           bool
	RedirectURIsRaw   string
	RedirectURIs      []string
	CredentialsScopes string
	CreatedAt         int64
}

func nullableStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// GetUserinfo returns userinfo claims for a user.
func (s *Storage) GetUserinfo(ctx context.Context, userID, clientID string, scopes []string) (*oidc.UserInfo, error) {
	var email string
	err := s.db.QueryRowContext(ctx, `SELECT email FROM users WHERE id=? AND disabled=0`, userID).Scan(&email)
	if err != nil {
		return nil, fmt.Errorf("user not found: %w", err)
	}
	info := &oidc.UserInfo{Subject: userID}
	for _, scope := range scopes {
		switch scope {
		case "email":
			info.UserInfoEmail = oidc.UserInfoEmail{Email: email, EmailVerified: oidc.Bool(s.emailVerified(ctx, userID))}
		case "profile":
			info.UserInfoProfile = oidc.UserInfoProfile{PreferredUsername: email}
		}
	}
	info.Claims = s.userGroupClaims(ctx, userID)
	return info, nil
}

func (s *Storage) userGroupClaims(ctx context.Context, userID string) map[string]any {
	rows, err := s.db.QueryContext(ctx,
		`SELECT gr.name FROM groups gr
		 INNER JOIN group_members gm ON gm.group_id = gr.id
		 WHERE gm.user_id=? ORDER BY gr.name`,
		userID,
	)
	groups := []string{}
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var name string
			rows.Scan(&name)
			groups = append(groups, name)
		}
	}
	return map[string]any{"groups": groups}
}

// IsRegisteredRedirect reports whether target exactly matches a registered URI.
func (s *Storage) IsRegisteredRedirect(ctx context.Context, target string) bool {
	if target == "" {
		return false
	}
	rows, err := s.db.QueryContext(ctx, `SELECT redirect_uris FROM oidc_clients`)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var uris []string
		if json.Unmarshal([]byte(raw), &uris) != nil {
			continue
		}
		for _, u := range uris {
			if u == target {
				return true
			}
		}
	}
	return false
}

// IsNativeRedirect reports whether a redirect URI belongs to a native client.
func IsNativeRedirect(uri string) bool { return hasCustomScheme(uri) }

func hasCustomScheme(uri string) bool {
	if uri == "" || isPlainHTTP(uri) || strings.HasPrefix(uri, "https://") {
		return false
	}
	return strings.Contains(uri, ":")
}

func isPlainHTTP(uri string) bool {
	return strings.HasPrefix(uri, "http://")
}

func isLoopbackURI(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
