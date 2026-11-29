package auth

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func manyAtOnce(n int, try func(i int) error) (allowed int32) {
	var wg sync.WaitGroup
	var count atomic.Int32
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			if err := try(i); err != errTooManyAttempts {
				count.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	return count.Load()
}

func TestGuessesAtOnceStayWithinTheLimit(t *testing.T) {
	ctx := context.Background()
	t.Run("email code", func(t *testing.T) {
		store, _ := otpStoreWithUser(t)
		code, _ := store.Issue(ctx, "u1", OTPAlone)
		n := manyAtOnce(60, func(i int) error { return store.Verify(ctx, "u1", OTPAlone, fmt.Sprintf("x%d", i)) })
		if n > otpMaxFails {
			t.Errorf("%d guesses were checked", n)
		}
		if store.Verify(ctx, "u1", OTPAlone, code) == nil {
			t.Error("the code worked after the limit")
		}
	})
	t.Run("authenticator", func(t *testing.T) {
		store, conn := totpStoreWithUser(t)
		enroll(t, store, conn)
		if n := manyAtOnce(60, func(int) error { return store.Validate(ctx, "u1", "abcdef") }); n > otpMaxFails {
			t.Errorf("%d guesses were checked", n)
		}
	})
	t.Run("recovery code", func(t *testing.T) {
		store, conn := totpStoreWithUser(t)
		enroll(t, store, conn)
		if n := manyAtOnce(20, func(int) error { return store.UseRecoveryCode(ctx, "u1", "nope") }); n > otpMaxFails {
			t.Errorf("%d guesses were checked", n)
		}
	})
}

func TestAuthenticatorCodeWorksOnceAtOnce(t *testing.T) {
	ctx := context.Background()
	store, conn := totpStoreWithUser(t)
	secret := enroll(t, store, conn)
	conn.Exec(`UPDATE users SET totp_last_step=0`)
	code, _ := totp.GenerateCode(secret, time.Now())
	var used atomic.Int32
	manyAtOnce(4, func(int) error {
		err := store.Validate(ctx, "u1", code)
		if err == nil {
			used.Add(1)
		}
		return err
	})
	if used.Load() != 1 {
		t.Errorf("one code was accepted %d times", used.Load())
	}
}

func TestLockEndsAfterTenMinutes(t *testing.T) {
	ctx := context.Background()
	store, conn := otpStoreWithUser(t)
	for range otpMaxFails {
		store.Verify(ctx, "u1", OTPAfterPassword, "x")
	}
	code := "123456"
	conn.Exec(`INSERT INTO otps (id, user_id, kind, code, created_at, expires_at) VALUES ('o','u1',?,?,?,?)`, OTPAfterPassword, store.hmacCode(code), time.Now().Unix(), time.Now().Add(time.Hour).Unix())
	if store.Verify(ctx, "u1", OTPAfterPassword, code) == nil {
		t.Fatal("the lock did not hold")
	}
	conn.Exec(`UPDATE otp_lockouts SET locked_until=locked_until-601, window_start=window_start-601`)
	if err := store.Verify(ctx, "u1", OTPAfterPassword, code); err != nil {
		t.Fatalf("the lock did not end: %v", err)
	}
}

func TestCodesOfOneKindDoNotWorkForTheOther(t *testing.T) {
	ctx := context.Background()
	store, _ := otpStoreWithUser(t)
	code, _ := store.Issue(ctx, "u1", OTPAlone)
	if store.Verify(ctx, "u1", OTPAfterPassword, code) == nil {
		t.Error("a code for signing in alone worked after a password")
	}
}
