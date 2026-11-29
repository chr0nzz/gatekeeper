package appicon

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	png := append([]byte("\x89PNG\x0D\x0A\x1A\x0A"), make([]byte, 20)...)
	for _, c := range []struct {
		data []byte
		mime string
		err  error
	}{
		{png, "image/png", nil},
		{[]byte("GIF89a........"), "image/gif", nil},
		{[]byte(`<svg xmlns="x"></svg>`), "image/svg+xml", nil},
		{[]byte("\xef\xbb\xbf <?xml version=\"1.0\"?>\n<!-- c --><SVG></SVG>"), "image/svg+xml", nil},
		{[]byte("<html><svg></svg></html>"), "", ErrNotImage},
		{[]byte("<?xml version=\"1.0\"?><html></html>"), "", ErrNotImage},
		{[]byte("plain"), "", ErrNotImage},
		{nil, "", ErrNotImage},
		{bytes.Repeat(png, MaxBytes), "", ErrTooBig},
	} {
		mime, err := Check(c.data)
		if mime != c.mime || !errors.Is(err, c.err) {
			t.Errorf("%.20q = %q %v, want %q %v", c.data, mime, err, c.mime, c.err)
		}
	}
}

func TestServeBlocksScripts(t *testing.T) {
	rec := httptest.NewRecorder()
	Serve(rec, httptest.NewRequest("GET", "/", nil), []byte("<svg/>"), "image/svg+xml")
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") || !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("policy = %q", csp)
	}
	rec = httptest.NewRecorder()
	Serve(rec, httptest.NewRequest("GET", "/", nil), nil, "")
	if rec.Code != 404 {
		t.Errorf("no icon = %d", rec.Code)
	}
}

func TestFetchRefusesPrivateAddresses(t *testing.T) {
	if _, _, err := Fetch(context.Background(), "http://127.0.0.1:1/x.png"); !errors.Is(err, ErrFetch) {
		t.Errorf("err = %v", err)
	}
}
