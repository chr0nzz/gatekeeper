package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/httpguard"
)

const sendTimeout = 15 * time.Second

func client(local bool) *http.Client {
	if local {
		return httpguard.LocalClient(sendTimeout)
	}
	return httpguard.Client(sendTimeout)
}

func sendDiscord(url, event, title, msg string) error {
	payload := map[string]interface{}{
		"embeds": []map[string]interface{}{
			{
				"title":       title,
				"description": msg,
				"color":       colorForEvent(event),
				"timestamp":   time.Now().UTC().Format(time.RFC3339),
				"footer":      map[string]string{"text": "GateKeeper"},
			},
		},
	}
	return postJSON(client(false), url, payload)
}

func colorForEvent(event string) int {
	switch {
	case event == "login.failure" || contains(event, "failed") || contains(event, "invalid"):
		return 0xED4245
	case contains(event, "warn") || contains(event, "recovery") || contains(event, "revoked") || contains(event, "disabled"):
		return 0xFEE75C
	default:
		return 0x57F287
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && containsStr(s, sub))
}

func containsStr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// withoutURL drops the address from an error, because it can hold a token.
func withoutURL(err error) error {
	var urlErr *neturl.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

func postJSON(c *http.Client, url string, payload interface{}) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if err := httpguard.ValidateURL(url); err != nil {
		return err
	}
	resp, err := c.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return withoutURL(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
