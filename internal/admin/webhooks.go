package admin

import (
	"errors"
	"net/http"

	"github.com/chr0nzz/gatekeeper/internal/db/queries"
	"github.com/chr0nzz/gatekeeper/internal/httpguard"
	"github.com/go-chi/chi/v5"
)

type webhookEvent struct{ Value, Label string }

type webhookGroup struct {
	Name   string
	Events []webhookEvent
}

var webhookGroups = []webhookGroup{
	{"Signing in", []webhookEvent{
		{"login.success", "Signed in"},
		{"login.passkey", "Signed in with a passkey"},
		{"login.failure", "Was refused"},
		{"otp.failed", "Wrong email code"},
		{"totp.failed", "Wrong authenticator code"},
		{"totp.recovery_used", "Used a recovery code"},
	}},
	{"Accounts", []webhookEvent{
		{"password.changed", "Password changed"},
		{"password.reset_requested", "Password reset asked for"},
		{"password.reset_completed", "Password reset done"},
		{"passkey.registered", "Passkey added"},
		{"passkey.revoked", "Passkey removed"},
		{"totp.enrolled", "Authenticator set up"},
		{"totp.revoked", "Authenticator removed"},
	}},
	{"Admin work", []webhookEvent{
		{"user.created", "Person added"},
		{"user.disabled", "Person disabled"},
		{"user.enabled", "Person enabled"},
		{"admin.password_set", "Password set by an admin"},
		{"session.revoked", "Sessions ended"},
	}},
}

type webhookType struct{ Value, Name string }

var webhookTypes = []webhookType{
	{"discord", "Discord"},
	{"slack", "Slack"},
	{"telegram", "Telegram"},
	{"ntfy", "ntfy.sh"},
	{"ntfy_self", "Your own ntfy"},
	{"generic", "JSON to any address"},
	{"email", "Email"},
}

func webhookLocal(kind, value string) bool {
	return value == "1" && (kind == "ntfy_self" || kind == "generic")
}

func webhookDetail(wh queries.Webhook) string {
	if wh.Local {
		return wh.Name + ", on my own network"
	}
	return wh.Name
}

func (h *Handlers) renderWebhooks(w http.ResponseWriter, r *http.Request, errMsg, okMsg string) {
	hooks, _ := h.webhooks.ListWebhooks(r.Context())
	names := map[string]string{}
	for _, t := range webhookTypes {
		names[t.Value] = t.Name
	}
	on := 0
	for _, wh := range hooks {
		if wh.Enabled {
			on++
		}
	}
	h.render(w, r, "admin_webhooks.html", map[string]interface{}{
		"Webhooks": hooks, "On": on, "TypeNames": names, "Error": errMsg, "Success": okMsg,
	})
}

func (h *Handlers) GetWebhooks(w http.ResponseWriter, r *http.Request) {
	h.renderWebhooks(w, r, "", "")
}

func (h *Handlers) PostTestWebhook(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	err := h.notifier.SendTest(r.Context(), id)
	h.auditLog.Log(r.Context(), "webhook.tested", "", h.adminIDFromRequest(r), r.RemoteAddr, id)
	if err != nil {
		msg := "The test was not sent: " + err.Error()
		wh, _ := h.webhooks.GetWebhook(r.Context(), id)
		if errors.Is(err, httpguard.ErrBlockedAddress) && wh != nil && !wh.Local && webhookLocal(wh.Type, "1") {
			msg = "The test was not sent. The address is on a private network. Choose Change and tick It is on my own network."
		}
		h.renderWebhooks(w, r, msg, "")
		return
	}
	h.renderWebhooks(w, r, "", "Test sent.")
}
