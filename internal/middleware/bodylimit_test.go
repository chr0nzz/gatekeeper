package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLimitBody(t *testing.T) {
	for _, c := range []struct {
		path string
		size int
		ok   bool
	}{
		{"/login", 10, true},
		{"/login/passkey/finish", 11, false},
		{"/backups/upload", 11, true},
		{"/backups/upload/x", 11, false},
	} {
		var err error
		h := LimitBody(10)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, err = io.ReadAll(r.Body) }))
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, c.path, strings.NewReader(strings.Repeat("a", c.size))))
		if (err == nil) != c.ok {
			t.Errorf("%s with %d bytes: err = %v, want accepted = %v", c.path, c.size, err, c.ok)
		}
	}
}
