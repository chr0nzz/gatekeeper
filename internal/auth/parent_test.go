package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSessionNeedsALiveParent(t *testing.T) {
	conn := testDB(t)
	store := NewSessionStore(conn, func() time.Duration { return time.Hour }, "")
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	parent, err := store.Create(httptest.NewRecorder(), r, SessionData{UserID: "u"})
	if err != nil {
		t.Fatal(err)
	}
	from := Parent{ID: parent, Started: time.Unix(1000, 0)}
	if _, err := store.CreateApp(r, "u", from); err != nil {
		t.Fatalf("live parent: %v", err)
	}
	if _, err := store.CreateApp(r, "someone-else", from); !errors.Is(err, ErrParentEnded) {
		t.Errorf("another person's parent: %v", err)
	}
	if err := store.RevokeAll(context.Background(), "u"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateApp(r, "u", from); !errors.Is(err, ErrParentEnded) {
		t.Errorf("ended parent: %v", err)
	}
	if _, err := store.CreateFrom(httptest.NewRecorder(), r, SessionData{UserID: "u"}, from); !errors.Is(err, ErrParentEnded) {
		t.Errorf("ended parent, browser: %v", err)
	}
}
