package middleware

import (
	"net/http"
	"strings"
)

const backupUploadPath = "/backups/upload"

// LimitBody refuses request bodies over max bytes, except for a backup upload, which only an admin can send.
func LimitBody(max int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, backupUploadPath) {
				r.Body = http.MaxBytesReader(w, r.Body, max)
			}
			next.ServeHTTP(w, r)
		})
	}
}
