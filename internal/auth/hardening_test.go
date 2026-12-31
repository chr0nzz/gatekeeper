package auth

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestMissingPasswordCostsAsMuchAsARealOne(t *testing.T) {
	for name, check := range map[string]func(){
		"unknown account":     func() { VerifyNoPassword("some password") },
		"account without one": func() { VerifyPassword("some password", "") },
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		check()
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; used < argonMemory*1024 {
			t.Errorf("%s: used %d bytes, so no password hash was made", name, used)
		}
	}
}

func TestPasswordHashesWaitForAFreeSlot(t *testing.T) {
	for range argonParallelHashes {
		argonSlots <- struct{}{}
	}
	done := make(chan struct{})
	go func() {
		VerifyNoPassword("some password")
		close(done)
	}()
	select {
	case <-done:
		t.Error("a hash ran while every slot was taken")
	case <-time.After(200 * time.Millisecond):
	}
	for range argonParallelHashes {
		<-argonSlots
	}
	<-done
}

func TestLimiterTakeCountsBeforeTheAttempt(t *testing.T) {
	l := NewLimiter(2, time.Minute)
	if !l.Take("10.0.0.1") || !l.Take("10.0.0.1") {
		t.Fatal("blocked too early")
	}
	if l.Take("10.0.0.1") {
		t.Fatal("a third attempt was allowed while two were running")
	}
	l.Release("10.0.0.1")
	if !l.Take("10.0.0.1") {
		t.Fatal("a released attempt still counts")
	}
}

func TestExpiredPasskeySessionsAreRemoved(t *testing.T) {
	conn := testDB(t)
	store, err := NewPasskeyStore(conn, "auth.example.com", "GateKeeper", "https://auth.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, id := range []string{"old", "live"} {
		if err := store.SaveSession(ctx, id, nil, &webauthn.SessionData{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Exec(`UPDATE webauthn_sessions SET expires_at=1 WHERE id='old'`); err != nil {
		t.Fatal(err)
	}
	store.CleanExpired(ctx)
	if _, err := store.GetSession(ctx, "live"); err != nil {
		t.Errorf("a live session was removed: %v", err)
	}
	var left int
	if err := conn.QueryRow(`SELECT COUNT(*) FROM webauthn_sessions`).Scan(&left); err != nil || left != 0 {
		t.Errorf("rows left = %d, err = %v", left, err)
	}
}
