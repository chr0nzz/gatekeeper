package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"time"
)

const (
	GrantCode     = "code"
	GrantWaiting  = "waiting"
	GrantScanned  = "scanned"
	GrantApproved = "approved"

	grantTTL = 2 * time.Minute
)

// ErrGrantInvalid is returned for a grant that is unknown, used, expired or belongs to an ended session.
var ErrGrantInvalid = errors.New("invalid or expired")

// AppGrantStore lets a signed-in browser hand a sign-in to the mobile app.
type AppGrantStore struct {
	db *sql.DB
}

// AppGrant is a phone waiting to be let in.
type AppGrant struct {
	Status string
	Number string
	Device string
	IP     string
}

// NewAppGrantStore creates an AppGrantStore.
func NewAppGrantStore(db *sql.DB) *AppGrantStore {
	return &AppGrantStore{db: db}
}

const grantLive = ` AND expires_at>?
	AND EXISTS (SELECT 1 FROM users u WHERE u.id=app_grants.user_id AND u.disabled=0)
	AND EXISTS (SELECT 1 FROM sessions s WHERE s.id=app_grants.session_id AND s.expires_at>?)`

func (g *AppGrantStore) create(ctx context.Context, userID, sessionID, status, challenge string) (string, error) {
	raw, err := randomToken(32)
	if err != nil {
		return "", err
	}
	_, err = g.db.ExecContext(ctx,
		`INSERT INTO app_grants (id, user_id, session_id, status, challenge, expires_at) VALUES (?,?,?,?,?,?)`,
		hashToken(raw), userID, sessionID, status, challenge, time.Now().Add(grantTTL).Unix())
	return raw, err
}

// CreateCode issues a code that only the holder of the challenge's verifier can redeem.
func (g *AppGrantStore) CreateCode(ctx context.Context, userID, sessionID, challenge string) (string, error) {
	return g.create(ctx, userID, sessionID, GrantCode, challenge)
}

// CreatePairing issues the token shown as a QR code.
func (g *AppGrantStore) CreatePairing(ctx context.Context, userID, sessionID string) (string, error) {
	return g.create(ctx, userID, sessionID, GrantWaiting, "")
}

func (g *AppGrantStore) take(ctx context.Context, where string, args ...any) (userID string, from Parent, err error) {
	now := time.Now().Unix()
	var at int64
	err = g.db.QueryRowContext(ctx,
		`DELETE FROM app_grants WHERE `+where+grantLive+`
		 RETURNING user_id, session_id, (SELECT created_at FROM sessions s WHERE s.id=app_grants.session_id)`,
		append(args, now, now)...).Scan(&userID, &from.ID, &at)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrGrantInvalid
	}
	from.Started = time.Unix(at, 0)
	return userID, from, err
}

// RedeemCode consumes a code and returns its user and their session.
func (g *AppGrantStore) RedeemCode(ctx context.Context, code, verifier string) (string, Parent, error) {
	sum := sha256.Sum256([]byte(verifier))
	return g.take(ctx, `id=? AND status='code' AND challenge=?`, hashToken(code), base64.RawURLEncoding.EncodeToString(sum[:]))
}

// Claim records the phone that scanned a pairing and returns its secret and the number both screens show.
func (g *AppGrantStore) Claim(ctx context.Context, token, device, ip string) (secret, number string, err error) {
	if secret, err = randomToken(32); err != nil {
		return "", "", err
	}
	n, err := rand.Int(rand.Reader, big.NewInt(100))
	if err != nil {
		return "", "", err
	}
	number = fmt.Sprintf("%02d", n)
	now := time.Now()
	res, err := g.db.ExecContext(ctx,
		`UPDATE app_grants SET status='scanned', secret=?, number=?, device=?, ip=?, expires_at=? WHERE id=? AND status='waiting'`+grantLive,
		hashToken(secret), number, device, ip, now.Add(grantTTL).Unix(), hashToken(token), now.Unix(), now.Unix())
	if err != nil {
		return "", "", err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return "", "", ErrGrantInvalid
	}
	return secret, number, nil
}

// Pairing returns a pairing made by a session.
func (g *AppGrantStore) Pairing(ctx context.Context, token, sessionID string) (*AppGrant, error) {
	var p AppGrant
	now := time.Now().Unix()
	err := g.db.QueryRowContext(ctx,
		`SELECT status, number, device, ip FROM app_grants WHERE id=? AND session_id=? AND status!='code'`+grantLive,
		hashToken(token), sessionID, now, now).Scan(&p.Status, &p.Number, &p.Device, &p.IP)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrGrantInvalid
	}
	return &p, err
}

// Approve lets in the phone that scanned a pairing.
func (g *AppGrantStore) Approve(ctx context.Context, token, sessionID string) error {
	now := time.Now().Unix()
	res, err := g.db.ExecContext(ctx,
		`UPDATE app_grants SET status='approved', expires_at=? WHERE id=? AND session_id=? AND status='scanned'`+grantLive,
		time.Now().Add(grantTTL).Unix(), hashToken(token), sessionID, now, now)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrGrantInvalid
	}
	return nil
}

// Cancel removes a pairing made by a session.
func (g *AppGrantStore) Cancel(ctx context.Context, token, sessionID string) {
	g.db.ExecContext(ctx, `DELETE FROM app_grants WHERE id=? AND session_id=?`, hashToken(token), sessionID)
}

// Answer reports whether a scanned pairing was approved, and for whom, without using it up.
func (g *AppGrantStore) Answer(ctx context.Context, secret string) (status, userID string, err error) {
	now := time.Now().Unix()
	err = g.db.QueryRowContext(ctx,
		`SELECT status, user_id FROM app_grants WHERE secret=? AND status IN ('scanned','approved')`+grantLive,
		hashToken(secret), now, now).Scan(&status, &userID)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrGrantInvalid
	}
	return status, userID, err
}

// Refuse removes a pairing the phone does not want.
func (g *AppGrantStore) Refuse(ctx context.Context, secret string) error {
	_, err := g.db.ExecContext(ctx, `DELETE FROM app_grants WHERE secret=?`, hashToken(secret))
	return err
}

// RedeemPairing consumes an approved pairing.
func (g *AppGrantStore) RedeemPairing(ctx context.Context, secret string) (string, Parent, error) {
	return g.take(ctx, `secret=? AND status='approved'`, hashToken(secret))
}

// CleanExpired removes grants nobody redeemed.
func (g *AppGrantStore) CleanExpired(ctx context.Context) {
	g.db.ExecContext(ctx, `DELETE FROM app_grants WHERE expires_at<?`, time.Now().Unix())
}
