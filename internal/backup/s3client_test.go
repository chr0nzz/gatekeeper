package backup

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestS3RefusesOddEndpoints(t *testing.T) {
	for _, endpoint := range []string{"", "file:///etc/passwd", "ftp://x", "http://", "http://u:p@x", "http://x?a=b", "http://x?", "http://x#f", "http://x#"} {
		if checkEndpoint(endpoint) == nil {
			t.Errorf("%q was accepted", endpoint)
		}
	}
	for _, endpoint := range []string{"https://s3.amazonaws.com", "http://127.0.0.1:9000", "http://minio:9000/base"} {
		if err := checkEndpoint(endpoint); err != nil {
			t.Errorf("%q: %v", endpoint, err)
		}
	}
}

func TestS3StaysOnItsEndpoint(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "redirect"):
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		case strings.HasSuffix(r.URL.Path, "denied"):
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("<Error><Code>AccessDenied</Code><Message>internal detail</Message></Error>"))
		default:
			w.Write([]byte("body"))
		}
	}))
	defer srv.Close()
	s := NewS3Storage(srv.URL, "b", "k", "s", "", "", true)
	ctx := context.Background()
	if data, err := s.Download(ctx, "ok"); err != nil || string(data) != "body" {
		t.Fatalf("download = %q, %v", data, err)
	}
	if _, err := s.Download(ctx, "redirect"); err == nil || reached {
		t.Errorf("a redirect was followed: %v", err)
	}
	if _, err := s.Download(ctx, "denied"); err == nil || !strings.Contains(err.Error(), "403 AccessDenied") || strings.Contains(err.Error(), "detail") {
		t.Errorf("denied = %v", err)
	}
	for _, odd := range []*S3Storage{NewS3Storage(srv.URL, "admin?x=", "k", "s", "", "", true), NewS3Storage(srv.URL, "b#", "k", "s", "", "", true), NewS3Storage(srv.URL, "b", "k", "s", "", "p?x=", true)} {
		if _, err := odd.Download(ctx, "ok"); err == nil {
			t.Errorf("bucket %q prefix %q was used", odd.client.bucket, odd.prefix)
		}
	}
	if _, err := NewS3Storage("http://169.254.169.254", "b", "k", "s", "", "", true).Download(ctx, "x"); err == nil {
		t.Error("a metadata address was reached")
	}
}
