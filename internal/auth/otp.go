package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const (
	otpTTL               = 10 * time.Minute
	otpMaxFails          = 5
	otpLockTime          = 10 * time.Minute
	otpMaxIssuePerWindow = 3
)

// The two ways an email code is used. Each has its own limits, so asking for codes alone cannot block a password sign-in.
const (
	OTPAfterPassword = "otp"
	OTPAlone         = "otp-alone"
)

var (
	errTooManyAttempts = errors.New("too many failed attempts, try again later")
	errInvalidCode     = errors.New("invalid code")
)

var ErrOTPLimit = errors.New("too many code requests, please wait before requesting another")

// OTPStore manages email one-time passwords.
type OTPStore struct {
	db        *sql.DB
	secretKey []byte
}

// NewOTPStore creates an OTPStore. secretKey is used to HMAC OTP codes before storage.
func NewOTPStore(db *sql.DB, secretKey []byte) *OTPStore {
	return &OTPStore{db: db, secretKey: secretKey}
}

// Issue generates a 6-digit OTP, stores its HMAC, and returns the plaintext code.
func (o *OTPStore) Issue(ctx context.Context, userID, kind string) (string, error) {
	if err := checkLockout(ctx, o.db, userID, kind); err != nil {
		return "", fmt.Errorf("%w: %w", ErrOTPLimit, err)
	}
	var issued int
	o.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM otps WHERE user_id=? AND kind=? AND created_at>? AND used=0`,
		userID, kind, time.Now().Add(-otpTTL).Unix(),
	).Scan(&issued)
	if issued >= otpMaxIssuePerWindow {
		return "", ErrOTPLimit
	}

	code := fmt.Sprintf("%06d", cryptoRandIntn(1000000))
	now := time.Now()
	_, err := o.db.ExecContext(ctx,
		`INSERT INTO otps (id, user_id, kind, code, created_at, expires_at) VALUES (?,?,?,?,?,?)`,
		uuid.New().String(), userID, kind, o.hmacCode(code), now.Unix(), now.Add(otpTTL).Unix(),
	)
	return code, err
}

func (o *OTPStore) Discard(ctx context.Context, userID, code string) {
	o.db.ExecContext(ctx, `DELETE FROM otps WHERE user_id=? AND code=? AND used=0`, userID, o.hmacCode(code))
}

// Verify validates a code for a user. Returns nil on success.
func (o *OTPStore) Verify(ctx context.Context, userID, kind, code string) error {
	last, err := countAttempt(ctx, o.db, userID, kind)
	if err != nil {
		return err
	}
	now := time.Now()
	var id, stored string
	err = o.db.QueryRowContext(ctx,
		`SELECT id, code FROM otps WHERE user_id=? AND kind=? AND expires_at>? AND used=0 ORDER BY created_at DESC, rowid DESC LIMIT 1`,
		userID, kind, now.Unix(),
	).Scan(&id, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return failedAttempt(ctx, o.db, userID, kind, last)
	}
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(stored), []byte(o.hmacCode(code))) {
		return failedAttempt(ctx, o.db, userID, kind, last)
	}
	res, err := o.db.ExecContext(ctx, `UPDATE otps SET used=1 WHERE id=? AND used=0`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.New("invalid or expired code")
	}
	clearAttempts(ctx, o.db, userID, kind)
	return nil
}

func (o *OTPStore) hmacCode(code string) string {
	mac := hmac.New(sha256.New, o.secretKey)
	mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

func checkLockout(ctx context.Context, db *sql.DB, userID, kind string) error {
	var lockedUntil sql.NullInt64
	err := db.QueryRowContext(ctx,
		`SELECT locked_until FROM otp_lockouts WHERE user_id=? AND lockout_type=?`,
		userID, kind,
	).Scan(&lockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if lockedUntil.Valid && time.Now().Unix() < lockedUntil.Int64 {
		return errTooManyAttempts
	}
	return nil
}

// countAttempt records a guess before it is checked, and refuses it once too many were made. It reports whether this is the last one allowed.
func countAttempt(ctx context.Context, db *sql.DB, userID, kind string) (last bool, err error) {
	if err := checkLockout(ctx, db, userID, kind); err != nil {
		return false, err
	}
	now := time.Now()
	windowStart := now.Add(-otpLockTime).Unix()
	var attempts int
	err = db.QueryRowContext(ctx,
		`INSERT INTO otp_lockouts (user_id, lockout_type, attempts, window_start) VALUES (?,?,1,?)
		 ON CONFLICT(user_id, lockout_type) DO UPDATE SET
		   attempts = CASE WHEN window_start <= ? THEN 1 ELSE attempts+1 END,
		   window_start = CASE WHEN window_start <= ? THEN ? ELSE window_start END
		 RETURNING attempts`,
		userID, kind, now.Unix(), windowStart, windowStart, now.Unix(),
	).Scan(&attempts)
	if err != nil {
		return false, err
	}
	if attempts > otpMaxFails {
		return false, errTooManyAttempts
	}
	return attempts == otpMaxFails, nil
}

func failedAttempt(ctx context.Context, db *sql.DB, userID, kind string, last bool) error {
	if !last {
		return errInvalidCode
	}
	if _, err := db.ExecContext(ctx,
		`UPDATE otp_lockouts SET locked_until=? WHERE user_id=? AND lockout_type=?`,
		time.Now().Add(otpLockTime).Unix(), userID, kind,
	); err != nil {
		return err
	}
	return errors.New("too many failed attempts, account locked for 10 minutes")
}

func clearAttempts(ctx context.Context, db *sql.DB, userID, kind string) {
	db.ExecContext(ctx, `DELETE FROM otp_lockouts WHERE user_id=? AND lockout_type=?`, userID, kind)
}

func cryptoRandIntn(n int) int {
	b := make([]byte, 4)
	rand.Read(b)
	v := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if v < 0 {
		v = -v
	}
	return v % n
}
