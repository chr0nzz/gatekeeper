package notify

import (
	"context"
	"database/sql"
	"fmt"
	"net"

	"github.com/chr0nzz/gatekeeper/internal/db/queries"
	"github.com/chr0nzz/gatekeeper/internal/mailer"
)

// Service dispatches notifications to configured webhooks.
type Service struct {
	db       *sql.DB
	webhooks *queries.WebhookStore
	mailer   *mailer.Mailer
}

// New creates a Service.
func New(db *sql.DB, webhooks *queries.WebhookStore, m *mailer.Mailer) *Service {
	return &Service{db: db, webhooks: webhooks, mailer: m}
}

// Dispatch sends a notification for the given audit event to all matching webhooks.
func (s *Service) Dispatch(event, userID, actorID, ip, detail string) {
	ctx := context.Background()
	whs, err := s.webhooks.ListEnabledForEvent(ctx, event)
	if err != nil {
		return
	}
	for _, wh := range whs {
		wh := wh
		go s.send(ctx, wh, event, userID, actorID, ip, detail)
	}
}

func (s *Service) resolveUser(ctx context.Context, userID string) string {
	if userID == "" {
		return ""
	}
	var name string
	s.db.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(display_name,''), email) FROM users WHERE id=?`, userID).Scan(&name)
	if name == "" {
		return userID
	}
	return name
}

func (s *Service) resolveApp(ctx context.Context, event, actorID string) string {
	if actorID == "" || (!appEvents[event] && event != "login.social") {
		return ""
	}
	var name string
	s.db.QueryRowContext(ctx, `SELECT name FROM forward_apps WHERE host=?`, actorID).Scan(&name)
	if name == "" {
		return actorID
	}
	return name
}

func cleanIP(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func (s *Service) send(ctx context.Context, wh queries.Webhook, event, userID, actorID, ip, detail string) {
	userDisplay := s.resolveUser(ctx, userID)
	app := s.resolveApp(ctx, event, actorID)
	ip = cleanIP(ip)
	title := buildTitle(event, userDisplay, app)
	msg := buildMessage(event, userDisplay, app, ip, detail)
	var sendErr error
	switch wh.Type {
	case "discord":
		sendErr = sendDiscord(wh.URL, event, title, msg)
	case "slack":
		sendErr = sendSlack(wh.URL, event, title, msg)
	case "telegram":
		sendErr = sendTelegram(wh.Token, wh.ChatID, title+"\n\n"+msg)
	case "ntfy":
		sendErr = sendNtfy("https://ntfy.sh", wh.Topic, "", "", title, msg, false)
	case "ntfy_self":
		sendErr = sendNtfy(wh.URL, wh.Topic, wh.Username, wh.Password, title, msg, wh.Local)
	case "generic":
		sendErr = sendGeneric(wh.URL, event, title, userID, app, ip, detail, wh.Local)
	case "email":
		sendErr = s.sendEmail(wh.URL, title, msg)
	default:
		sendErr = fmt.Errorf("unknown webhook type: %s", wh.Type)
	}

	n := queries.Notification{
		WebhookID:   wh.ID,
		WebhookName: wh.Name,
		Event:       event,
		UserID:      userID,
		IP:          ip,
		Detail:      detail,
	}
	if sendErr != nil {
		n.Status = "failed"
		n.Error = sendErr.Error()
	} else {
		n.Status = "sent"
	}
	s.webhooks.LogNotification(ctx, n)
}

// SendTest dispatches a test notification to a single webhook by ID.
func (s *Service) SendTest(ctx context.Context, webhookID string) error {
	wh, err := s.webhooks.GetWebhook(ctx, webhookID)
	if err != nil || wh == nil {
		return fmt.Errorf("webhook not found")
	}
	const title = "GateKeeper test"
	msg := "Test notification from GateKeeper."
	switch wh.Type {
	case "discord":
		return sendDiscord(wh.URL, "test.ping", title, msg)
	case "slack":
		return sendSlack(wh.URL, "test.ping", title, msg)
	case "telegram":
		return sendTelegram(wh.Token, wh.ChatID, msg)
	case "ntfy":
		return sendNtfy("https://ntfy.sh", wh.Topic, "", "", title, msg, false)
	case "ntfy_self":
		return sendNtfy(wh.URL, wh.Topic, wh.Username, wh.Password, title, msg, wh.Local)
	case "generic":
		return sendGeneric(wh.URL, "test.ping", title, "", "", "", "GateKeeper test notification", wh.Local)
	case "email":
		return s.sendEmail(wh.URL, title, msg)
	}
	return fmt.Errorf("unknown type")
}

var appEvents = map[string]bool{"login.success": true, "login.passkey": true, "login.qr": true, "login.handoff": true, "forwardauth.denied": true}

var appTitles = map[string]string{
	"login.success":      "%s signed in to %s",
	"login.passkey":      "%s signed in to %s with a passkey",
	"login.qr":           "%s signed in to %s by phone",
	"login.social":       "%s signed in with %s",
	"login.handoff":      "%s reached %s",
	"forwardauth.denied": "%s was refused at %s",
}

var titles = map[string]string{
	"login.success":            "%s signed in",
	"login.passkey":            "%s signed in with a passkey",
	"login.qr":                 "%s signed in by phone",
	"login.social":             "%s signed in with a social account",
	"login.handoff":            "%s reached another site",
	"forwardauth.denied":       "%s was refused at an app",
	"login.failure":            "%s was refused",
	"otp.failed":               "%s entered a wrong email code",
	"totp.failed":              "%s entered a wrong authenticator code",
	"totp.recovery_used":       "%s used a recovery code",
	"password.changed":         "%s changed their password",
	"password.reset_requested": "%s was sent a password reset",
	"password.reset_completed": "%s reset their password",
	"passkey.registered":       "%s added a passkey",
	"passkey.revoked":          "%s had a passkey removed",
	"totp.enrolled":            "%s set up an authenticator",
	"totp.revoked":             "%s had their authenticator removed",
	"user.created":             "%s was added",
	"user.disabled":            "%s was disabled",
	"user.enabled":             "%s was enabled",
	"admin.password_set":       "%s had a password set by an admin",
	"session.revoked":          "%s had sessions ended",
}

func buildTitle(event, user, app string) string {
	if user == "" {
		user = "Someone"
	}
	if f := appTitles[event]; f != "" && app != "" {
		return fmt.Sprintf(f, user, app)
	}
	if f := titles[event]; f != "" {
		return fmt.Sprintf(f, user)
	}
	return "GateKeeper: " + event
}

func buildMessage(event, user, app, ip, detail string) string {
	msg := fmt.Sprintf("Event: %s", event)
	if user != "" {
		msg += fmt.Sprintf("\nUser: %s", user)
	}
	if app != "" {
		label := "App"
		if event == "login.social" {
			label = "Provider"
		}
		msg += fmt.Sprintf("\n%s: %s", label, app)
	}
	if ip != "" {
		msg += fmt.Sprintf("\nIP: %s", ip)
	}
	if detail != "" {
		msg += fmt.Sprintf("\nDetail: %s", detail)
	}
	return msg
}

func (s *Service) sendEmail(to, title, msg string) error {
	if s.mailer == nil {
		return fmt.Errorf("SMTP not configured")
	}
	return s.mailer.SendRaw(to, "GateKeeper: "+title, msg)
}
