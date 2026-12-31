package ui

import (
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestParallelLoginsCannotPassTheLimit(t *testing.T) {
	u := newUIHarness(t)
	u.addUser(t, uiAuthEmail, uiAuthPassword)
	var checked atomic.Int64
	var wg sync.WaitGroup
	for range 2 * loginMaxFails {
		wg.Go(func() {
			rec := u.postForm("/login", url.Values{"email": {uiAuthEmail}, "password": {"wrong password"}})
			if strings.Contains(rec.Body.String(), "Invalid credentials") {
				checked.Add(1)
			}
		})
	}
	wg.Wait()
	if n := checked.Load(); n != loginMaxFails {
		t.Errorf("passwords checked = %d, want %d", n, loginMaxFails)
	}
}

func TestRightPasswordDoesNotUseUpTheLimit(t *testing.T) {
	u := newUIHarness(t)
	u.addUser(t, uiAuthEmail, uiAuthPassword)
	for range loginMaxFails + 1 {
		rec := u.postForm("/login", url.Values{"email": {uiAuthEmail}, "password": {uiAuthPassword}})
		if strings.Contains(rec.Body.String(), "Too many login attempts") {
			t.Fatal("successful sign-ins were rate limited")
		}
	}
}
