package appicon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/httpguard"
)

// MaxBytes is the largest icon that is stored.
const MaxBytes = 512 * 1024

var (
	ErrNotImage = errors.New("that is not an image")
	ErrTooBig   = errors.New("the image is larger than 512 KB")
	ErrFetch    = errors.New("the image could not be downloaded")
)

// Check returns the type of an uploaded or downloaded icon.
func Check(data []byte) (string, error) {
	if len(data) > MaxBytes {
		return "", ErrTooBig
	}
	mime, _, _ := strings.Cut(http.DetectContentType(data), ";")
	if strings.HasPrefix(mime, "image/") {
		return mime, nil
	}
	head := bytes.ToLower(bytes.TrimSpace(bytes.TrimPrefix(data[:min(len(data), 1024)], []byte("\xef\xbb\xbf"))))
	if bytes.HasPrefix(head, []byte("<svg")) || bytes.HasPrefix(head, []byte("<?xml")) && bytes.Contains(head, []byte("<svg")) {
		return "image/svg+xml", nil
	}
	return "", ErrNotImage
}

// Fetch downloads an icon.
func Fetch(ctx context.Context, url string) (data []byte, mime string, err error) {
	resp, err := httpguard.Get(ctx, url, 10*time.Second)
	if err != nil {
		return nil, "", ErrFetch
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", ErrFetch
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, MaxBytes+1))
	if err != nil || len(data) == 0 {
		return nil, "", ErrFetch
	}
	mime, err = Check(data)
	return data, mime, err
}

// Serve writes a stored icon. The policy stops a script inside an SVG from running.
func Serve(w http.ResponseWriter, r *http.Request, data []byte, mime string) {
	if len(data) == 0 {
		http.NotFound(w, r)
		return
	}
	if mime == "" {
		mime = "image/png"
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Write(data)
}
