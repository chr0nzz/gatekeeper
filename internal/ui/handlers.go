package ui

import (
	"bytes"
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/audit"
	"github.com/chr0nzz/gatekeeper/internal/auth"
	"github.com/chr0nzz/gatekeeper/internal/auth/social"
	"github.com/chr0nzz/gatekeeper/internal/db/queries"
	"github.com/chr0nzz/gatekeeper/internal/httpguard"
	"github.com/chr0nzz/gatekeeper/internal/mailer"
	gkmiddleware "github.com/chr0nzz/gatekeeper/internal/middleware"
	oidcstore "github.com/chr0nzz/gatekeeper/internal/oidc"
	gktemplates "github.com/chr0nzz/gatekeeper/internal/templates"
	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	webauthnlib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp"
)

const (
	forcedPasswordPath = "/profile/password?forced=1"

	loginMaxFails  = 20
	loginWindowDur = 15 * time.Minute
)

type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]*limEntry
}

type limEntry struct {
	fails   int
	resetAt time.Time
}

func newLoginLimiter() *loginLimiter {
	l := &loginLimiter{entries: make(map[string]*limEntry)}
	go func() {
		t := time.NewTicker(5 * time.Minute)
		for range t.C {
			l.mu.Lock()
			now := time.Now()
			for ip, e := range l.entries {
				if now.After(e.resetAt) {
					delete(l.entries, ip)
				}
			}
			l.mu.Unlock()
		}
	}()
	return l
}

func (l *loginLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	e, ok := l.entries[ip]
	if !ok || now.After(e.resetAt) {
		l.entries[ip] = &limEntry{fails: 0, resetAt: now.Add(loginWindowDur)}
		return true
	}
	return e.fails < loginMaxFails
}

func (l *loginLimiter) record(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	e, ok := l.entries[ip]
	if !ok || now.After(e.resetAt) {
		l.entries[ip] = &limEntry{fails: 1, resetAt: now.Add(loginWindowDur)}
		return
	}
	e.fails++
}

// take counts an attempt before it is made and reports whether it is allowed.
func (l *loginLimiter) take(key string, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	e, ok := l.entries[key]
	if !ok || now.After(e.resetAt) {
		e = &limEntry{resetAt: now.Add(loginWindowDur)}
		l.entries[key] = e
	}
	if e.fails >= limit {
		return false
	}
	e.fails++
	return true
}

func (l *loginLimiter) release(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[ip]; ok && e.fails > 0 {
		e.fails--
	}
}

// Handlers holds all user-facing handler dependencies.
type Handlers struct {
	db             *sql.DB
	users          *queries.UserStore
	sessions       *auth.SessionStore
	otps           *auth.OTPStore
	totp           *auth.TOTPStore
	passkeys       *auth.PasskeyStore
	resetStore     *auth.PasswordResetStore
	settings       *queries.SettingsStore
	trustedDevices *auth.TrustedDeviceStore
	mailer         *mailer.Mailer
	auditLog       *audit.Logger
	renderer       *gktemplates.Renderer
	oidcStorage    *oidcstore.Storage
	policies       *queries.PolicyStore
	invites        *queries.InviteStore
	socialAccounts *queries.SocialStore
	qrTokens       *queries.QRTokenStore
	handoff        *auth.HandoffStore
	redirects      *auth.RedirectPolicy
	limiter        *loginLimiter
	codeLimiter    *loginLimiter
	appLimiter     *loginLimiter
	passLimiter    *loginLimiter
	appGrants      *auth.AppGrantStore
	apps           *queries.AppStore
	baseURL        string
	issuer         string
	secretKey      string
	cookieDomain   string
}

// New creates a user-facing Handlers.
func New(
	db *sql.DB,
	users *queries.UserStore,
	sessions *auth.SessionStore,
	otps *auth.OTPStore,
	totp *auth.TOTPStore,
	passkeys *auth.PasskeyStore,
	resetStore *auth.PasswordResetStore,
	settings *queries.SettingsStore,
	trustedDevices *auth.TrustedDeviceStore,
	m *mailer.Mailer,
	auditLog *audit.Logger,
	renderer *gktemplates.Renderer,
	oidcStorage *oidcstore.Storage,
	baseURL, issuer, secretKey, cookieDomain string,
	policies *queries.PolicyStore,
	invites *queries.InviteStore,
	socialAccounts *queries.SocialStore,
	qrTokens *queries.QRTokenStore,
	handoff *auth.HandoffStore,
	redirects *auth.RedirectPolicy,
) *Handlers {
	return &Handlers{
		db: db, users: users, sessions: sessions, otps: otps, totp: totp,
		passkeys: passkeys, resetStore: resetStore, settings: settings,
		trustedDevices: trustedDevices, mailer: m,
		auditLog: auditLog, renderer: renderer, oidcStorage: oidcStorage,
		policies: policies, invites: invites, socialAccounts: socialAccounts,
		qrTokens: qrTokens, handoff: handoff, redirects: redirects,
		limiter: newLoginLimiter(), codeLimiter: newLoginLimiter(),
		appLimiter: newLoginLimiter(), passLimiter: newLoginLimiter(),
		appGrants: auth.NewAppGrantStore(db),
		apps:      queries.NewAppStore(db),
		baseURL:   baseURL, issuer: issuer,
		secretKey: secretKey, cookieDomain: cookieDomain,
	}
}

func (h *Handlers) renderCSRF(w http.ResponseWriter, r *http.Request, name string, data map[string]interface{}) {
	out := h.brand(r)
	out["CSRFToken"] = h.csrf(r)
	for k, v := range data {
		out[k] = v
	}
	h.renderer.Render(w, name, out)
}

func (h *Handlers) csrf(r *http.Request) string {
	return gkmiddleware.CSRFToken(r)
}

func (h *Handlers) checkCSRF(r *http.Request) bool {
	token := h.csrf(r)
	return token != "" && r.FormValue("csrf_token") == token
}

func (h *Handlers) passwordPolicy(ctx context.Context) auth.PasswordPolicy {
	return auth.LoadPasswordPolicy(func(key, fallback string) string {
		return h.settings.Get(ctx, key, fallback)
	})
}

func (h *Handlers) checkPasswordPolicy(ctx context.Context, password string) error {
	return h.passwordPolicy(ctx).Check(password)
}

func remoteIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func pendingStep(data *auth.SessionData) string {
	if data == nil || data.UserID == "" {
		return "/login"
	}
	if data.PendingTOTP {
		return "/login/totp"
	}
	if data.PendingOTP {
		return "/login/otp"
	}
	return ""
}

func (h *Handlers) nextStep(ctx context.Context, data *auth.SessionData) string {
	if step := pendingStep(data); step != "" {
		return step
	}
	user, err := h.users.GetByID(ctx, data.UserID)
	if err != nil || user == nil || user.Disabled {
		return "/login"
	}
	if user.ForcePasswordChange {
		return forcedPasswordPath
	}
	return ""
}

func (h *Handlers) revokeUserAccess(ctx context.Context, userID, keepSession string) error {
	ctx, cancel := auth.Finish(ctx)
	defer cancel()
	err := errors.Join(
		h.sessions.RevokeUser(ctx, userID, keepSession),
		h.trustedDevices.RevokeAll(ctx, userID),
		h.oidcStorage.RevokeUserTokens(ctx, userID),
	)
	if err != nil {
		slog.Error("revoke access failed", "user_id", userID, "err", err)
	}
	return err
}

// requireSession reads the whole request before it looks at the session, so that a request held open cannot outlive it.
func (h *Handlers) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		data, _, err := h.sessions.Get(r)
		if err != nil || data == nil || data.UserID == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if step := h.nextStep(r.Context(), data); step != "" && (step != forcedPasswordPath || r.URL.Path != "/profile/password") {
			http.Redirect(w, r, step, http.StatusFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Mount registers all user-facing routes.
func (h *Handlers) Mount(r chi.Router) {
	r.Get("/", h.GetHome)
	r.Get("/avatar/{id}", h.GetAvatar)
	r.Get("/login", h.GetLogin)
	r.Post("/login", h.PostLogin)
	r.Get("/login/otp", h.GetOTP)
	r.Post("/login/otp", h.PostOTP)
	r.Get("/login/totp", h.GetTOTP)
	r.Post("/login/totp", h.PostTOTP)
	r.Get("/login/totp/recovery", h.GetTOTPRecovery)
	r.Post("/login/totp/recovery", h.PostTOTPRecovery)
	r.Post("/login/passkey/begin", h.PostPasskeyLoginBegin)
	r.Post("/login/passkey/finish", h.PostPasskeyLoginFinish)
	r.Get("/login/denied", h.GetLoginDenied)
	r.Post("/login/qr/begin", h.PostQRBegin)
	r.Get("/login/qr/poll", h.GetQRPoll)
	r.Get("/login/qr/approve", h.GetQRApprove)
	r.Post("/login/qr/approve", h.PostQRApprove)
	r.Get("/forgot-password", h.GetForgotPassword)
	r.Post("/forgot-password", h.PostForgotPassword)
	r.Get("/reset-password", h.GetResetPassword)
	r.Post("/reset-password", h.PostResetPassword)
	r.Post("/logout", h.PostLogout)
	r.Get("/register", h.GetRegister)
	r.Post("/register", h.PostRegister)
	r.Get("/auth/social/{provider}/begin", h.GetSocialBegin)
	r.Get("/auth/social/{provider}/callback", h.GetSocialCallback)
	h.mountApp(r)

	r.Group(func(r chi.Router) {
		r.Use(h.requireSession)
		r.Get("/security", h.GetSecurity)
		r.Get("/devices", h.GetDevices)
		r.Get("/devices/add", http.RedirectHandler("/devices", http.StatusFound).ServeHTTP)
		r.Post("/devices/add", h.PostAddPhone)
		r.Post("/devices/add/status", h.PostAddPhoneStatus)
		r.Post("/devices/add/answer", h.PostAddPhoneAnswer)
		r.Get("/profile", h.GetEditProfile)
		r.Get("/apps/ask", h.GetAskForKey)
		r.Post("/apps/ask", h.PostAskForKey)
		r.Post("/profile/name", h.PostProfileName)
		r.Post("/profile/avatar", h.PostProfileAvatar)
		r.Get("/profile/password", h.GetChangePassword)
		r.Post("/profile/password", h.PostChangePassword)
		r.Get("/profile/totp/enroll", h.GetTOTPEnroll)
		r.Post("/profile/totp/enroll", h.PostTOTPEnroll)
		r.Get("/profile/totp/recovery-codes", h.GetTOTPRecoveryCodes)
		r.Post("/profile/totp/recovery-codes", h.PostTOTPRecoveryCodes)
		r.Get("/profile/totp/disable", h.GetTOTPDisable)
		r.Post("/profile/totp/disable", h.PostTOTPDisable)
		r.Get("/register/passkey", h.GetPasskeyRegister)
		r.Post("/register/passkey/begin", h.PostPasskeyRegisterBegin)
		r.Post("/register/passkey/finish", h.PostPasskeyRegisterFinish)
		r.Post("/passkey/{id}/delete", h.PostPasskeyDelete)
		r.Post("/session/{id}/revoke", h.PostSessionRevoke)
		r.Post("/sessions/revoke-others", h.PostRevokeOtherSessions)
		r.Post("/social/{id}/disconnect", h.PostSocialDisconnect)
	})
}

func (h *Handlers) loginPage(r *http.Request, redirectURI, oidcRequest string) map[string]interface{} {
	ctx := r.Context()
	mode := h.settings.Get(ctx, "registration_mode", "disabled")
	data := map[string]interface{}{
		"RedirectURI":     redirectURI,
		"OIDCRequest":     oidcRequest,
		"CanRegister":     (mode == "open" || mode == "approval") && !fromApp(redirectURI) && !inAppFlow(r),
		"SocialProviders": h.enabledSocialProviders(ctx),
	}
	key := ""
	if oidcRequest != "" {
		if req, err := h.oidcStorage.AuthRequestByID(ctx, oidcRequest); err == nil {
			key = "oidc:" + req.GetClientID()
		}
	} else if u, err := url.Parse(h.redirects.Sanitize(redirectURI)); err == nil && u.Host != "" {
		key, _, _ = h.apps.ForwardHost(ctx, u.Host)
	}
	if app, err := h.apps.Get(ctx, key); key != "" && err == nil {
		data["AppName"] = app.Name
		data["AppIcon"] = app.IconPath
	}
	return data
}

func (h *Handlers) GetLogin(w http.ResponseWriter, r *http.Request) {
	redirectURI := r.URL.Query().Get("redirect_uri")
	oidcRequest := r.URL.Query().Get("oidc_request")
	data, sessID, _ := h.sessions.Get(r)
	if data != nil && data.UserID != "" && !data.PendingOTP && !data.PendingTOTP {
		user, _ := h.users.GetByID(r.Context(), data.UserID)
		if user == nil || user.Disabled {
			h.sessions.Destroy(w, r, sessID)
		} else {
			method := ""
			if oidcRequest != "" {
				method = "sso"
			}
			data.OIDCRequestID = oidcRequest
			data.RedirectURI = redirectURI
			h.completeLogin(w, r, sessID, data, method)
			return
		}
	}

	tplData := h.loginPage(r, redirectURI, oidcRequest)
	if errCode := r.URL.Query().Get("social_err"); errCode != "" {
		tplData["Error"] = socialErrMsg(errCode)
	}
	if r.URL.Query().Get("success") == "password_reset" {
		tplData["Success"] = "Password reset. Sign in with your new password."
	}
	h.renderCSRF(w, r, "login.html", tplData)
}

func rememberDevice(r *http.Request) bool {
	v := r.FormValue("remember_device")
	return v == "1" || v == "on" || v == "true"
}

func orBlank(s string) string {
	if s == "" {
		return "(blank)"
	}
	return s
}

func (h *Handlers) PostLogin(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	ip := remoteIP(r)
	redirectURI := r.FormValue("redirect_uri")
	oidcRequest := r.FormValue("oidc_request")

	loginErr := func(msg string) {
		d := h.loginPage(r, redirectURI, oidcRequest)
		d["Error"] = msg
		d["Email"] = r.FormValue("email")
		d["Mode"] = r.FormValue("login_mode")
		h.renderCSRF(w, r, "login.html", d)
	}

	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	password := r.FormValue("password")
	loginMode := r.FormValue("login_mode")

	if !h.limiter.take(ip, loginMaxFails) {
		h.auditLog.Log(r.Context(), audit.EventLoginFailure, "", "", r.RemoteAddr, "rate limited: "+orBlank(email))
		loginErr("Too many login attempts. Please try again later.")
		return
	}

	user, err := h.users.GetByEmail(r.Context(), email)
	if err != nil || user == nil {
		auth.VerifyNoPassword(password)
		h.auditLog.Log(r.Context(), audit.EventLoginFailure, "", "", r.RemoteAddr, "unknown email: "+orBlank(email))
		loginErr("Invalid credentials")
		return
	}
	if user.Disabled {
		auth.VerifyNoPassword(password)
		h.auditLog.Log(r.Context(), audit.EventLoginFailure, user.ID, "", r.RemoteAddr, "account disabled")
		loginErr("Invalid credentials")
		return
	}
	if !h.emailDomainAllowed(r, email) {
		auth.VerifyNoPassword(password)
		h.auditLog.Log(r.Context(), audit.EventLoginFailure, user.ID, "", r.RemoteAddr, "domain not allowed: "+email)
		loginErr("Invalid credentials")
		return
	}

	if (password == "" || loginMode == "passwordless") && user.PasswordlessEnabled {
		h.limiter.release(ip)
		if !h.codeLimiter.take(ip, loginMaxFails) {
			h.auditLog.Log(r.Context(), audit.EventLoginFailure, user.ID, "", r.RemoteAddr, "rate limited: "+email)
			loginErr("Too many login attempts. Please try again later.")
			return
		}
		if msg := h.handleOTPDispatch(w, r, user, redirectURI, oidcRequest, "passwordless"); msg != "" {
			loginErr(msg)
		}
		return
	}

	if auth.VerifyPassword(password, user.PasswordHash) != nil {
		h.auditLog.Log(r.Context(), audit.EventLoginFailure, user.ID, "", r.RemoteAddr, "wrong password")
		loginErr("Invalid credentials")
		return
	}
	h.limiter.release(ip)

	if auth.NeedsRehash(user.PasswordHash) {
		if fresh, err := auth.HashPassword(password); err == nil {
			h.users.SetPassword(r.Context(), user.ID, fresh, user.ForcePasswordChange)
		}
	}

	if h.trustedDevices.IsTrusted(r, user.ID) {
		sessID, _ := h.sessions.Create(w, r, auth.SessionData{UserID: user.ID, RedirectURI: redirectURI, OIDCRequestID: oidcRequest})
		data := &auth.SessionData{UserID: user.ID, RedirectURI: redirectURI, OIDCRequestID: oidcRequest}
		h.completeLogin(w, r, sessID, data, "trusted-device")
		return
	}

	if user.TOTPEnabled {
		h.sessions.Create(w, r, auth.SessionData{
			UserID:        user.ID,
			PendingTOTP:   true,
			RedirectURI:   redirectURI,
			OIDCRequestID: oidcRequest,
		})
		http.Redirect(w, r, "/login/totp", http.StatusFound)
		return
	}

	if msg := h.handleOTPDispatch(w, r, user, redirectURI, oidcRequest, "password"); msg != "" {
		loginErr(msg)
	}
}

func otpKind(method string) string {
	if method == "passwordless" {
		return auth.OTPAlone
	}
	return auth.OTPAfterPassword
}

func (h *Handlers) handleOTPDispatch(w http.ResponseWriter, r *http.Request, user *queries.User, redirectURI, oidcRequest, method string) string {
	code, err := h.otps.Issue(r.Context(), user.ID, otpKind(method))
	if errors.Is(err, auth.ErrOTPLimit) {
		return "Too many codes or wrong attempts. Try again in 10 minutes."
	}
	if err != nil {
		slog.Error("issue login code failed", "user_id", user.ID, "err", err)
		return "Could not create a sign-in code. Please try again."
	}
	if err := h.mailer.SendOTP(r.Context(), user.Email, code); err != nil {
		slog.Error("send login code failed", "user_id", user.ID, "err", err)
		h.otps.Discard(r.Context(), user.ID, code)
		h.auditLog.Log(r.Context(), audit.EventOTPSendFailed, user.ID, "", r.RemoteAddr, "email could not be sent")
		return "The sign-in code could not be emailed. Please try again or contact your admin."
	}
	h.auditLog.Log(r.Context(), audit.EventOTPSent, user.ID, "", r.RemoteAddr, "")
	h.sessions.Create(w, r, auth.SessionData{
		UserID:        user.ID,
		PendingOTP:    true,
		RedirectURI:   redirectURI,
		OIDCRequestID: oidcRequest,
		LoginMethod:   method,
	})
	http.Redirect(w, r, "/login/otp", http.StatusFound)
	return ""
}

func (h *Handlers) GetOTP(w http.ResponseWriter, r *http.Request) {
	h.renderCSRF(w, r, "otp.html", map[string]interface{}{"OIDCRequest": r.URL.Query().Get("oidc_request")})
}

func (h *Handlers) PostOTP(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	data, sessID, err := h.sessions.Get(r)
	if err != nil || data == nil || !data.PendingOTP {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	code := strings.TrimSpace(r.FormValue("code"))
	if err := h.otps.Verify(r.Context(), data.UserID, otpKind(data.LoginMethod), code); err != nil {
		h.auditLog.Log(r.Context(), audit.EventOTPFailed, data.UserID, "", r.RemoteAddr, "wrong email code")
		h.renderCSRF(w, r, "otp.html", map[string]interface{}{"Error": err.Error()})
		return
	}

	if otpKind(data.LoginMethod) == auth.OTPAlone {
		h.codeLimiter.release(remoteIP(r))
	}
	h.users.MarkEmailVerified(r.Context(), data.UserID)
	h.auditLog.Log(r.Context(), audit.EventOTPVerified, data.UserID, "", r.RemoteAddr, "")
	enabled, err := h.totp.Enabled(r.Context(), data.UserID)
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	if enabled && !h.trustedDevices.IsTrusted(r, data.UserID) {
		data.PendingOTP, data.PendingTOTP = false, true
		if err := h.sessions.Update(r.Context(), sessID, *data); err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/login/totp", http.StatusFound)
		return
	}
	if rememberDevice(r) {
		h.trustedDevices.Trust(w, r, data.UserID)
	}
	h.completeFactorLogin(w, r, sessID, data)
}

func (h *Handlers) GetTOTP(w http.ResponseWriter, r *http.Request) {
	h.renderCSRF(w, r, "totp.html", map[string]interface{}{"OIDCRequest": r.URL.Query().Get("oidc_request")})
}

func (h *Handlers) PostTOTP(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	data, sessID, err := h.sessions.Get(r)
	if err != nil || data == nil || !data.PendingTOTP {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	code := strings.TrimSpace(r.FormValue("code"))
	if err := h.totp.Validate(r.Context(), data.UserID, code); err != nil {
		h.auditLog.Log(r.Context(), audit.EventTOTPFailed, data.UserID, "", r.RemoteAddr, "wrong authenticator code")
		h.renderCSRF(w, r, "totp.html", map[string]interface{}{"Error": err.Error()})
		return
	}

	h.auditLog.Log(r.Context(), audit.EventTOTPVerified, data.UserID, "", r.RemoteAddr, "")
	if rememberDevice(r) {
		h.trustedDevices.Trust(w, r, data.UserID)
	}
	h.completeFactorLogin(w, r, sessID, data)
}

func (h *Handlers) GetTOTPRecovery(w http.ResponseWriter, r *http.Request) {
	h.renderCSRF(w, r, "totp_recovery.html", nil)
}

func (h *Handlers) PostTOTPRecovery(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	data, sessID, err := h.sessions.Get(r)
	if err != nil || data == nil || !data.PendingTOTP {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	if err := h.totp.UseRecoveryCode(r.Context(), data.UserID, code); err != nil {
		h.renderCSRF(w, r, "totp_recovery.html", map[string]interface{}{"Error": err.Error()})
		return
	}
	h.auditLog.Log(r.Context(), audit.EventTOTPRecoveryUsed, data.UserID, "", r.RemoteAddr, "")
	if rememberDevice(r) {
		h.trustedDevices.Trust(w, r, data.UserID)
	}
	h.completeFactorLogin(w, r, sessID, data)
}

func (h *Handlers) loginActor(ctx context.Context, oidcRequestID, redirectURI string) string {
	if oidcRequestID != "" && h.oidcStorage != nil {
		if req, err := h.oidcStorage.AuthRequestByID(ctx, oidcRequestID); err == nil && req != nil {
			var name string
			h.db.QueryRowContext(ctx, `SELECT name FROM oidc_clients WHERE client_id=?`, req.GetClientID()).Scan(&name)
			if name != "" {
				return name
			}
			return req.GetClientID()
		}
	}
	if redirectURI != "" {
		if u, err := url.Parse(redirectURI); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return ""
}

const socialMethodPrefix = "social:"

func (h *Handlers) completeFactorLogin(w http.ResponseWriter, r *http.Request, sessID string, data *auth.SessionData) {
	method := data.LoginMethod
	if provider, ok := strings.CutPrefix(method, socialMethodPrefix); ok {
		h.auditLog.Log(r.Context(), "login.social", data.UserID, provider, r.RemoteAddr, "")
		method = ""
	} else if method == "" {
		method = "password"
	}
	h.completeLogin(w, r, sessID, data, method)
}

func (h *Handlers) completeLogin(w http.ResponseWriter, r *http.Request, sessID string, data *auth.SessionData, method string) {
	target, deniedApp := h.finishLogin(w, r, sessID, data, method)
	if deniedApp != "" {
		h.renderDenied(w, r, deniedApp)
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (h *Handlers) loginTarget(w http.ResponseWriter, r *http.Request, sessID string, data *auth.SessionData) string {
	target, deniedApp := h.finishLogin(w, r, sessID, data, "")
	if deniedApp != "" {
		return "/login/denied?oidc_request=" + url.QueryEscape(data.OIDCRequestID)
	}
	return target
}

func (h *Handlers) finishLogin(w http.ResponseWriter, r *http.Request, sessID string, data *auth.SessionData, method string) (string, string) {
	user, _ := h.users.GetByID(r.Context(), data.UserID)
	if user == nil || user.Disabled {
		h.sessions.Destroy(w, r, sessID)
		return "/login?social_err=account_disabled", ""
	}
	if !h.emailDomainAllowed(r, user.Email) {
		h.sessions.Destroy(w, r, sessID)
		h.auditLog.Log(r.Context(), audit.EventLoginFailure, user.ID, "", r.RemoteAddr, "domain not allowed: "+user.Email)
		return "/login?social_err=domain_not_allowed", ""
	}
	h.confirmSocialLink(w, r, user.ID)
	data.PendingOTP = false
	data.PendingTOTP = false
	h.sessions.Update(r.Context(), sessID, *data)
	if user.ForcePasswordChange {
		return forcedPasswordPath + "&redirect_uri=" + url.QueryEscape(data.RedirectURI), ""
	}
	if method != "" {
		actor := h.loginActor(r.Context(), data.OIDCRequestID, data.RedirectURI)
		h.auditLog.Log(r.Context(), audit.EventLoginSuccess, data.UserID, actor, r.RemoteAddr, method)
	}

	if data.OIDCRequestID != "" && h.oidcStorage != nil {
		browser := oidcstore.Browser(r)
		req, err := h.oidcStorage.AuthRequestByID(oidcstore.WithBrowser(r.Context(), browser), data.OIDCRequestID)
		if err != nil {
			slog.Warn("app sign-in not finished", "id", data.OIDCRequestID, "err", err)
			return "/", ""
		}
		var policyID string
		if err := h.db.QueryRowContext(r.Context(), `SELECT policy_id FROM oidc_clients WHERE client_id=?`, req.GetClientID()).Scan(&policyID); err != nil {
			slog.Error("find app rule failed", "client_id", req.GetClientID(), "err", err)
			return "", req.GetClientID()
		}
		if policyID != "" {
			if ok, err := h.policies.IsUserInPolicyByID(r.Context(), policyID, data.UserID); err != nil || !ok {
				return "", req.GetClientID()
			}
		}
		if err := h.oidcStorage.AuthRequestDone(r.Context(), data.OIDCRequestID, data.UserID, browser); err != nil {
			slog.Warn("app sign-in not finished", "id", data.OIDCRequestID, "err", err)
			return "/", ""
		}
		h.apps.Touch(r.Context(), data.UserID, "oidc:"+req.GetClientID())
		return "/authorize/callback?id=" + url.QueryEscape(data.OIDCRequestID), ""
	}

	return h.redirectURL(r.Context(), data.UserID, sessID, data.RedirectURI), ""
}

func (h *Handlers) GetLoginDenied(w http.ResponseWriter, r *http.Request) {
	app := ""
	if h.oidcStorage != nil {
		if req, err := h.oidcStorage.AuthRequestByID(r.Context(), r.URL.Query().Get("oidc_request")); err == nil && req != nil {
			app = req.GetClientID()
		}
	}
	h.renderDenied(w, r, app)
}

const socialLinkCookie = "__Host-gk_social_link"

type pendingSocialLink struct {
	UserID     string
	Provider   string
	ProviderID string
	Email      string
	Expires    int64
}

func (h *Handlers) setPendingSocialLink(w http.ResponseWriter, link pendingSocialLink) error {
	plain, err := json.Marshal(link)
	if err != nil {
		return err
	}
	value, err := auth.EncryptSecret(plain, []byte(h.secretKey))
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: socialLinkCookie, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	return nil
}

func (h *Handlers) confirmSocialLink(w http.ResponseWriter, r *http.Request, userID string) {
	c, err := r.Cookie(socialLinkCookie)
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: socialLinkCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, MaxAge: -1})
	plain, err := auth.DecryptSecret(c.Value, []byte(h.secretKey))
	if err != nil {
		return
	}
	var link pendingSocialLink
	if json.Unmarshal(plain, &link) != nil || link.UserID != userID || time.Now().Unix() > link.Expires {
		return
	}
	if existing, _ := h.socialAccounts.FindByProvider(r.Context(), link.Provider, link.ProviderID); existing != nil {
		return
	}
	h.socialAccounts.Create(r.Context(), userID, link.Provider, link.ProviderID, link.Email)
	h.auditLog.Log(r.Context(), "social.linked", userID, link.Provider, r.RemoteAddr, "confirmed")
}

func (h *Handlers) redirectURL(ctx context.Context, userID, sessID, target string) string {
	target = h.redirects.Sanitize(target)
	cross := h.needsCrossDomain(target)
	slog.Debug("login redirect", "cross_domain", cross, "cookie_domain", h.cookieDomain)
	if !cross {
		return target
	}
	u, err := url.Parse(target)
	if err != nil {
		return "/"
	}
	token, err := h.handoff.Create(ctx, userID, sessID, u.Host)
	if err != nil {
		slog.Error("handoff token create failed", "err", err)
		return "/"
	}
	return u.Scheme + "://" + u.Host + "/_gk/auth" +
		"?token=" + url.QueryEscape(token) +
		"&redirect=" + url.QueryEscape(u.RequestURI())
}

func (h *Handlers) redirect(w http.ResponseWriter, r *http.Request, userID, sessID, target string) {
	http.Redirect(w, r, h.redirectURL(r.Context(), userID, sessID, target), http.StatusFound)
}

func (h *Handlers) needsCrossDomain(target string) bool {
	if h.cookieDomain == "" {
		return false
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return false
	}
	suffix := strings.TrimPrefix(h.cookieDomain, ".")
	host := u.Hostname()
	return host != suffix && !strings.HasSuffix(host, "."+suffix)
}

func (h *Handlers) PostPasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	options, session, err := h.passkeys.WebAuthn().BeginDiscoverableLogin(
		webauthnlib.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sessID, _ := auth.RandomTokenExport(32)
	h.passkeys.SaveSession(r.Context(), sessID, nil, session)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Passkey-Session", sessID)
	json.NewEncoder(w).Encode(options)
}

func (h *Handlers) PostPasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	sessID := r.Header.Get("X-Passkey-Session")
	sessionData, err := h.passkeys.GetSession(r.Context(), sessID)
	if err != nil {
		http.Error(w, "session expired", http.StatusBadRequest)
		return
	}

	parsedResponse, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	userID, email, cred, err := h.passkeys.FindCredentialByID(r.Context(), parsedResponse.RawID)
	if err != nil {
		http.Error(w, "credential not found", http.StatusUnauthorized)
		return
	}

	waUser, err := h.passkeys.LoadUser(r.Context(), userID, email)
	if err != nil {
		http.Error(w, "user load error", http.StatusInternalServerError)
		return
	}

	updatedCred, err := h.passkeys.WebAuthn().ValidateDiscoverableLogin(
		func(rawID, userHandle []byte) (webauthnlib.User, error) {
			return waUser, nil
		},
		*sessionData, parsedResponse,
	)
	if err != nil {
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	_ = cred
	h.passkeys.UpdateCredential(r.Context(), userID, updatedCred)

	redirectURI := r.URL.Query().Get("redirect_uri")
	oidcRequest := r.URL.Query().Get("oidc_request")
	if user, _ := h.users.GetByID(r.Context(), userID); user == nil || user.Disabled {
		h.auditLog.Log(r.Context(), audit.EventLoginFailure, userID, "", r.RemoteAddr, "passkey for disabled or deleted account")
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	} else if !h.emailDomainAllowed(r, user.Email) {
		h.auditLog.Log(r.Context(), audit.EventLoginFailure, userID, "", r.RemoteAddr, "domain not allowed: "+user.Email)
		http.Error(w, "Your email domain is not allowed here.", http.StatusForbidden)
		return
	}
	sessData := auth.SessionData{UserID: userID, RedirectURI: redirectURI, OIDCRequestID: oidcRequest}
	loginSessID, err := h.sessions.Create(w, r, sessData)
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	h.auditLog.Log(r.Context(), audit.EventLoginPasskey, userID, h.loginActor(r.Context(), oidcRequest, redirectURI), r.RemoteAddr, "")

	target := h.loginTarget(w, r, loginSessID, &sessData)
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(target))
}

func (h *Handlers) brand(r *http.Request) map[string]interface{} {
	return map[string]interface{}{
		"BrandName":         h.settings.Get(r.Context(), "login_app_name", ""),
		"BrandLogoURL":      h.settings.Get(r.Context(), "login_logo_url", ""),
		"BrandTagline":      h.settings.Get(r.Context(), "login_tagline", ""),
		"PasswordMinLength": h.passwordPolicy(r.Context()).MinLength,
	}
}

func (h *Handlers) GetForgotPassword(w http.ResponseWriter, r *http.Request) {
	h.renderCSRF(w, r, "forgot_password.html", h.brand(r))
}

func (h *Handlers) PostForgotPassword(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	ip := remoteIP(r)

	data := h.brand(r)
	data["Success"] = "If an account with that email exists, a reset link has been sent."
	h.renderCSRF(w, r, "forgot_password.html", data)

	go func() {
		ctx := context.WithoutCancel(r.Context())
		if err := auth.CheckResetRateLimit(ctx, h.db, email, "email", r); err != nil {
			return
		}
		if err := auth.CheckResetRateLimit(ctx, h.db, ip, "ip", r); err != nil {
			return
		}
		user, err := h.users.GetByEmail(ctx, email)
		if err != nil || user == nil {
			return
		}
		token, err := h.resetStore.IssueToken(ctx, user.ID)
		if err != nil {
			return
		}
		resetURL := h.baseURL + "/reset-password?token=" + token
		h.mailer.SendPasswordReset(ctx, email, resetURL)
		h.auditLog.Log(ctx, audit.EventPasswordResetReq, user.ID, "", ip, email)
	}()
}

func (h *Handlers) GetResetPassword(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	_, err := h.resetStore.ValidateToken(r.Context(), token)
	if err != nil {
		d := h.brand(r)
		d["Error"] = "This link is invalid or has expired."
		h.renderCSRF(w, r, "reset_password.html", d)
		return
	}
	d := h.brand(r)
	d["Token"] = token
	h.renderCSRF(w, r, "reset_password.html", d)
}

func (h *Handlers) PostResetPassword(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	token := r.FormValue("token")
	password := r.FormValue("password")
	confirm := r.FormValue("confirm")

	resetErr := func(msg, tok string) {
		d := h.brand(r)
		d["Error"] = msg
		d["Token"] = tok
		h.renderCSRF(w, r, "reset_password.html", d)
	}

	if password != confirm {
		resetErr("Passwords do not match", token)
		return
	}
	if err := h.checkPasswordPolicy(r.Context(), password); err != nil {
		resetErr(err.Error(), token)
		return
	}

	userID, err := h.resetStore.Redeem(r.Context(), token)
	if err != nil {
		h.auditLog.Log(r.Context(), audit.EventPasswordResetBad, "", "", r.RemoteAddr, "")
		resetErr("This link is invalid or has expired.", "")
		return
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		resetErr(err.Error(), token)
		return
	}

	if err := h.users.SetPassword(r.Context(), userID, hash, false); err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	h.users.MarkEmailVerified(r.Context(), userID)
	revoked := h.revokeUserAccess(r.Context(), userID, "")
	h.auditLog.Log(r.Context(), audit.EventPasswordResetDone, userID, "", r.RemoteAddr, "")

	user, _ := h.users.GetByID(r.Context(), userID)
	if user != nil {
		h.mailer.SendPasswordChanged(r.Context(), user.Email)
	}
	if revoked != nil {
		resetErr("Your password is changed, but your other devices could not be signed out. Sign in and do it under Devices.", "")
		return
	}
	http.Redirect(w, r, "/login?success=password_reset", http.StatusFound)
}

func (h *Handlers) PostLogout(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	_, sessID, _ := h.sessions.Get(r)
	if sessID != "" {
		h.sessions.Destroy(w, r, sessID)
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (h *Handlers) EndSession(w http.ResponseWriter, r *http.Request) {
	data, sessID, _ := h.sessions.Get(r)
	if sessID != "" {
		h.sessions.Destroy(w, r, sessID)
		userID := ""
		if data != nil {
			userID = data.UserID
		}
		h.auditLog.Log(r.Context(), "session.oidc_logout", userID, "", r.RemoteAddr, "")
	}
	target := r.FormValue("post_logout_redirect_uri")
	if target == "" {
		target = r.URL.Query().Get("post_logout_redirect_uri")
	}
	if target != "" && (h.oidcStorage.IsRegisteredRedirect(r.Context(), target) || h.redirects.Allowed(target)) {
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (h *Handlers) GetAvatar(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	data, mime := h.users.GetAvatar(r.Context(), id)
	if len(data) == 0 {
		http.NotFound(w, r)
		return
	}
	if mime == "" {
		mime = "image/jpeg"
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Write(data)
}

func (h *Handlers) PostProfileName(w http.ResponseWriter, r *http.Request) {
	data, _, err := h.sessions.Get(r)
	if err != nil || data == nil || data.UserID == "" {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	name := strings.TrimSpace(r.FormValue("display_name"))
	h.users.SetDisplayName(r.Context(), data.UserID, name)
	http.Redirect(w, r, "/?success=name", http.StatusFound)
}

func (h *Handlers) PostProfileAvatar(w http.ResponseWriter, r *http.Request) {
	sess, _, err := h.sessions.Get(r)
	if err != nil || sess == nil || sess.UserID == "" {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	user, _ := h.users.GetByID(r.Context(), sess.UserID)
	if user == nil {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	if code := h.fetchAvatar(r.Context(), user); code != "" {
		http.Redirect(w, r, "/profile?avatar_err="+code, http.StatusFound)
		return
	}
	http.Redirect(w, r, "/profile?success=picture", http.StatusFound)
}

// fetchAvatar saves the user's Gravatar picture and returns what went wrong, if anything.
func (h *Handlers) fetchAvatar(ctx context.Context, user *queries.User) string {
	hash := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(user.Email))))
	resp, err := httpguard.Client(10 * time.Second).Get(fmt.Sprintf("https://www.gravatar.com/avatar/%x?s=160&d=404", hash))
	if err != nil {
		return "not_found"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "not_found"
	}
	imgData, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil || len(imgData) == 0 {
		return "fetch_failed"
	}
	mime, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	if !strings.HasPrefix(mime, "image/") || mime == "image/svg+xml" {
		return "fetch_failed"
	}
	h.users.SetAvatar(ctx, user.ID, imgData, mime)
	return ""
}

func (h *Handlers) changePasswordPage(r *http.Request, user *queries.User, errMsg string) map[string]interface{} {
	return map[string]interface{}{
		"Error":             errMsg,
		"TOTPEnabled":       user.TOTPEnabled,
		"Forced":            user.ForcePasswordChange,
		"RedirectURI":       r.FormValue("redirect_uri"),
		"CSRFToken":         h.csrf(r),
		"PasswordMinLength": h.passwordPolicy(r.Context()).MinLength,
	}
}

func (h *Handlers) GetChangePassword(w http.ResponseWriter, r *http.Request) {
	data, _, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	user, err := h.users.GetByID(r.Context(), data.UserID)
	if err != nil || user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	h.renderCSRF(w, r, "change_password.html", h.changePasswordPage(r, user, ""))
}

// changePassword sets a new password, ends every session but keepSession, and returns what went wrong, if anything.
func (h *Handlers) changePassword(r *http.Request, user *queries.User, keepSession, currentPass, newPass, code string) string {
	ctx := r.Context()
	if !h.passLimiter.take(keepSession, loginMaxFails) || !h.passLimiter.take(user.ID, 5*loginMaxFails) {
		return "Too many attempts. Try again later."
	}
	if auth.VerifyPassword(currentPass, user.PasswordHash) != nil {
		h.auditLog.Log(ctx, "password.change_refused", user.ID, "", r.RemoteAddr, "wrong password")
		return "Current password is incorrect"
	}
	h.passLimiter.release(keepSession)
	h.passLimiter.release(user.ID)
	if err := h.checkPasswordPolicy(ctx, newPass); err != nil {
		return err.Error()
	}
	if user.TOTPEnabled && h.totp.Validate(ctx, user.ID, strings.TrimSpace(code)) != nil {
		return "Invalid TOTP code"
	}
	hash, err := auth.HashPassword(newPass)
	if err != nil {
		return err.Error()
	}
	if saved, err := h.users.ReplacePassword(ctx, user.ID, user.PasswordHash, hash); err != nil || !saved {
		return "The password could not be saved. Try again."
	}
	revoked := h.revokeUserAccess(ctx, user.ID, keepSession)
	h.auditLog.Log(ctx, audit.EventPasswordChanged, user.ID, "", r.RemoteAddr, "")
	h.mailer.SendPasswordChanged(ctx, user.Email)
	if revoked != nil {
		return "Your password is changed, but your other devices could not be signed out. Sign them out under Devices."
	}
	return ""
}

func (h *Handlers) PostChangePassword(w http.ResponseWriter, r *http.Request) {
	data, sessID, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}

	user, err := h.users.GetByID(r.Context(), data.UserID)
	if err != nil || user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	current := r.FormValue("current_password")
	newPass := r.FormValue("new_password")
	confirm := r.FormValue("confirm_password")

	if newPass != confirm {
		h.renderCSRF(w, r, "change_password.html", h.changePasswordPage(r, user, "Passwords do not match"))
		return
	}
	if msg := h.changePassword(r, user, sessID, current, newPass, r.FormValue("totp_code")); msg != "" {
		h.renderCSRF(w, r, "change_password.html", h.changePasswordPage(r, user, msg))
		return
	}
	redirectURI := r.FormValue("redirect_uri")
	if user.ForcePasswordChange && data.OIDCRequestID != "" && redirectURI == data.RedirectURI {
		if _, err := h.oidcStorage.AuthRequestByID(r.Context(), data.OIDCRequestID); err == nil {
			h.completeLogin(w, r, sessID, data, "")
			return
		}
	}
	if redirectURI != "" {
		h.redirect(w, r, user.ID, sessID, redirectURI)
		return
	}
	http.Redirect(w, r, "/security?success=password", http.StatusSeeOther)
}

func (h *Handlers) GetTOTPEnroll(w http.ResponseWriter, r *http.Request) {
	data, _, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	user, err := h.users.GetByID(r.Context(), data.UserID)
	if err != nil || user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	key, err := auth.GenerateSecret(h.issuer, user.Email)
	if err != nil {
		http.Error(w, "TOTP generation failed", http.StatusInternalServerError)
		return
	}
	h.renderTOTPEnroll(w, r, key, "")
}

func (h *Handlers) renderTOTPEnroll(w http.ResponseWriter, r *http.Request, key *otp.Key, errMsg string) {
	png, err := auth.QRCodePNG(key)
	if err != nil {
		http.Error(w, "QR code generation failed", http.StatusInternalServerError)
		return
	}
	h.renderCSRF(w, r, "totp_enroll.html", map[string]interface{}{
		"Secret":    key.Secret(),
		"QRCodeB64": base64.StdEncoding.EncodeToString(png),
		"Error":     errMsg,
		"CSRFToken": h.csrf(r),
	})
}

func (h *Handlers) PostTOTPEnroll(w http.ResponseWriter, r *http.Request) {
	data, _, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	secret := r.FormValue("secret")
	code := strings.TrimSpace(r.FormValue("code"))

	codes, err := h.totp.ConfirmEnrollment(r.Context(), data.UserID, secret, code)
	if err != nil {
		user, userErr := h.users.GetByID(r.Context(), data.UserID)
		if userErr != nil || user == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		key, keyErr := auth.KeyFromSecret(h.issuer, user.Email, secret)
		if keyErr != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		h.renderTOTPEnroll(w, r, key, err.Error())
		return
	}
	h.trustedDevices.RevokeAll(r.Context(), data.UserID)
	h.auditLog.Log(r.Context(), audit.EventTOTPEnrolled, data.UserID, "", r.RemoteAddr, "")
	h.renderCSRF(w, r, "totp_recovery_display.html", map[string]interface{}{"Codes": codes})
}

func (h *Handlers) GetTOTPRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	h.renderCSRF(w, r, "totp_recovery_display.html", nil)
}

func (h *Handlers) PostTOTPRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	data, _, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if err := h.totp.Validate(r.Context(), data.UserID, strings.TrimSpace(r.FormValue("code"))); err != nil {
		h.auditLog.Log(r.Context(), audit.EventTOTPFailed, data.UserID, "", r.RemoteAddr, "new recovery codes")
		h.renderCSRF(w, r, "totp_recovery_display.html", map[string]interface{}{"Error": err.Error()})
		return
	}
	codes, err := h.totp.NewRecoveryCodes(r.Context(), data.UserID)
	if err != nil {
		http.Error(w, "Could not create recovery codes", http.StatusInternalServerError)
		return
	}
	h.auditLog.Log(r.Context(), audit.EventTOTPNewCodes, data.UserID, "", r.RemoteAddr, "")
	h.renderCSRF(w, r, "totp_recovery_display.html", map[string]interface{}{"Codes": codes})
}

func (h *Handlers) GetTOTPDisable(w http.ResponseWriter, r *http.Request) {
	h.renderCSRF(w, r, "totp_disable.html", nil)
}

func (h *Handlers) PostTOTPDisable(w http.ResponseWriter, r *http.Request) {
	data, _, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	if err := h.totp.Validate(r.Context(), data.UserID, code); err != nil {
		h.renderCSRF(w, r, "totp_disable.html", map[string]interface{}{"Error": "Invalid TOTP code"})
		return
	}
	h.totp.Revoke(r.Context(), data.UserID)
	h.auditLog.Log(r.Context(), audit.EventTOTPRevoked, data.UserID, "", r.RemoteAddr, "self")
	http.Redirect(w, r, "/security", http.StatusFound)
}

func (h *Handlers) GetPasskeyRegister(w http.ResponseWriter, r *http.Request) {
	h.renderCSRF(w, r, "passkey_register.html", nil)
}

func (h *Handlers) PostPasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	data, _, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	user, err := h.users.GetByID(r.Context(), data.UserID)
	if err != nil || user == nil {
		http.Error(w, "user not found", http.StatusUnauthorized)
		return
	}
	waUser, err := h.passkeys.LoadUser(r.Context(), user.ID, user.Email)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	options, session, err := h.passkeys.WebAuthn().BeginRegistration(waUser,
		webauthnlib.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
	)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sessID, _ := auth.RandomTokenExport(32)
	h.passkeys.SaveSession(r.Context(), sessID, &user.ID, session)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Passkey-Session", sessID)
	json.NewEncoder(w).Encode(options)
}

func (h *Handlers) PostPasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	data, _, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	user, err := h.users.GetByID(r.Context(), data.UserID)
	if err != nil || user == nil {
		http.Error(w, "user not found", http.StatusUnauthorized)
		return
	}

	sessID := r.Header.Get("X-Passkey-Session")
	sessionData, err := h.passkeys.GetSession(r.Context(), sessID)
	if err != nil {
		http.Error(w, "session expired", http.StatusBadRequest)
		return
	}

	waUser, err := h.passkeys.LoadUser(r.Context(), user.ID, user.Email)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	parsedResponse, err := protocol.ParseCredentialCreationResponseBody(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cred, err := h.passkeys.WebAuthn().CreateCredential(waUser, *sessionData, parsedResponse)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		name = "Passkey"
	}
	if err := h.passkeys.RegisterCredential(r.Context(), user.ID, name, cred); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h.auditLog.Log(r.Context(), audit.EventPasskeyRegistered, user.ID, "", r.RemoteAddr, name)
	w.WriteHeader(http.StatusOK)
}

func (h *Handlers) PostPasskeyDelete(w http.ResponseWriter, r *http.Request) {
	data, _, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	h.passkeys.DeleteCredential(r.Context(), data.UserID, id)
	h.auditLog.Log(r.Context(), audit.EventPasskeyRevoked, data.UserID, "", r.RemoteAddr, "")
	http.Redirect(w, r, "/security", http.StatusFound)
}

func (h *Handlers) PostSessionRevoke(w http.ResponseWriter, r *http.Request) {
	data, currentID, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	if id != currentID {
		if err := h.sessions.RevokeSession(r.Context(), data.UserID, id); err != nil {
			http.Error(w, "The device could not be signed out. Try again.", http.StatusInternalServerError)
			return
		}
		h.auditLog.Log(r.Context(), audit.EventSessionRevoked, data.UserID, "", r.RemoteAddr, "")
	}
	http.Redirect(w, r, "/devices", http.StatusFound)
}

func (h *Handlers) PostRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	data, currentID, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	if err := h.revokeUserAccess(r.Context(), data.UserID, currentID); err != nil {
		http.Error(w, "The other devices could not be signed out. Try again.", http.StatusInternalServerError)
		return
	}
	h.auditLog.Log(r.Context(), audit.EventSessionRevoked, data.UserID, "", r.RemoteAddr, "")
	http.Redirect(w, r, "/devices", http.StatusFound)
}

func (h *Handlers) GetRegister(w http.ResponseWriter, r *http.Request) {
	mode := h.settings.Get(r.Context(), "registration_mode", "disabled")
	token := r.URL.Query().Get("invite")

	if token != "" {
		inv, err := h.invites.GetByToken(r.Context(), token)
		if err != nil || inv == nil || inv.IsUsed() || inv.IsExpired() {
			h.renderCSRF(w, r, "register.html", map[string]interface{}{"Invalid": true})
			return
		}
		d := h.brand(r)
		d["Token"] = token
		d["Email"] = inv.Email
		d["CSRFToken"] = h.csrf(r)
		h.renderCSRF(w, r, "register.html", d)
		return
	}

	if inAppFlow(r) {
		http.Redirect(w, r, "/login?social_err=app_flow", http.StatusFound)
		return
	}

	if mode == "approval" && r.URL.Query().Get("pending") == "1" {
		h.renderCSRF(w, r, "register.html", map[string]interface{}{"Pending": true})
		return
	}

	switch mode {
	case "open", "approval":
		d := h.brand(r)
		d["CSRFToken"] = h.csrf(r)
		d["Mode"] = mode
		h.renderCSRF(w, r, "register.html", d)
	default:
		http.NotFound(w, r)
	}
}

func (h *Handlers) PostRegister(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}

	mode := h.settings.Get(r.Context(), "registration_mode", "disabled")
	token := r.FormValue("invite_token")
	if token == "" && inAppFlow(r) {
		http.Redirect(w, r, "/login?social_err=app_flow", http.StatusSeeOther)
		return
	}

	var invLockedEmail string
	var invID string

	if token != "" {
		inv, err := h.invites.GetByToken(r.Context(), token)
		if err != nil || inv == nil || inv.IsUsed() || inv.IsExpired() {
			h.renderCSRF(w, r, "register.html", map[string]interface{}{"Invalid": true})
			return
		}
		invLockedEmail = inv.Email
		invID = inv.ID
	} else if mode != "open" && mode != "approval" {
		http.NotFound(w, r)
		return
	}

	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	if invLockedEmail != "" {
		email = strings.ToLower(strings.TrimSpace(invLockedEmail))
	}
	if email == "" {
		email = invLockedEmail
	}
	password := r.FormValue("password")
	confirm := r.FormValue("confirm_password")

	errData := func(msg string) map[string]interface{} {
		d := h.brand(r)
		d["Error"] = msg
		d["Token"] = token
		d["Email"] = invLockedEmail
		d["Mode"] = mode
		d["CSRFToken"] = h.csrf(r)
		return d
	}

	if addr, err := mail.ParseAddress(email); err != nil || addr.Address != email {
		h.renderCSRF(w, r, "register.html", errData("Enter a valid email address."))
		return
	}
	if !h.registrationDomainAllowed(r, email) {
		h.renderCSRF(w, r, "register.html", errData("Registration is not allowed for this email domain."))
		return
	}
	if err := h.checkPasswordPolicy(r.Context(), password); err != nil {
		h.renderCSRF(w, r, "register.html", errData(err.Error()))
		return
	}
	if password != confirm {
		h.renderCSRF(w, r, "register.html", errData("Passwords do not match."))
		return
	}
	ip := remoteIP(r)
	if !h.codeLimiter.take(ip, loginMaxFails) {
		h.renderCSRF(w, r, "register.html", errData("Too many attempts. Please try again later."))
		return
	}
	if existing, _ := h.users.GetByEmail(r.Context(), email); existing != nil {
		h.auditLog.Log(r.Context(), "user.register_duplicate", existing.ID, "", r.RemoteAddr, email)
		h.mailer.SendDuplicateRegistration(r.Context(), email)
		h.renderCSRF(w, r, "register.html", map[string]interface{}{"Pending": true})
		return
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}

	if mode == "approval" && token == "" {
		userID, err := h.users.CreatePending(r.Context(), email, hash)
		if err != nil {
			h.renderCSRF(w, r, "register.html", errData("Could not create account. Please try again."))
			return
		}
		h.auditLog.Log(r.Context(), "user.pending", userID, "", r.RemoteAddr, email)
		h.renderCSRF(w, r, "register.html", map[string]interface{}{"Pending": true})
		return
	}

	if invID != "" {
		if ok, err := h.invites.Claim(r.Context(), invID); err != nil || !ok {
			h.renderCSRF(w, r, "register.html", map[string]interface{}{"Invalid": true})
			return
		}
	}
	userID, err := h.users.Create(r.Context(), email, hash, false)
	if err != nil {
		h.renderCSRF(w, r, "register.html", errData("Could not create account. Please try again."))
		return
	}
	if invID != "" {
		if err := h.invites.ApplyPolicies(r.Context(), invID, userID); err != nil {
			slog.Error("apply invite rules failed", "user_id", userID, "err", err)
		}
	}
	h.auditLog.Log(r.Context(), "user.registered", userID, "", r.RemoteAddr, email)
	if invLockedEmail != "" {
		data := auth.SessionData{UserID: userID}
		sessID, err := h.sessions.Create(w, r, data)
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		h.completeLogin(w, r, sessID, &data, "")
		return
	}
	user, err := h.users.GetByID(r.Context(), userID)
	if err != nil || user == nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	if msg := h.handleOTPDispatch(w, r, user, "", "", "password"); msg != "" {
		d := h.loginPage(r, "", "")
		d["Error"] = "Your account is ready. " + msg
		d["Email"] = email
		h.renderCSRF(w, r, "login.html", d)
	}
}

func (h *Handlers) registrationDomainAllowed(r *http.Request, email string) bool {
	raw := h.settings.Get(r.Context(), "registration_allowed_domains", "")
	if raw == "" {
		return true
	}
	atIdx := strings.LastIndex(email, "@")
	if atIdx < 0 {
		return false
	}
	domain := strings.ToLower(email[atIdx+1:])
	for _, d := range strings.Split(raw, ",") {
		if strings.TrimSpace(strings.ToLower(d)) == domain {
			return true
		}
	}
	return false
}

func (h *Handlers) emailDomainAllowed(r *http.Request, email string) bool {
	raw := h.settings.Get(r.Context(), "allowed_email_domains", "")
	if raw == "" {
		return true
	}
	atIdx := strings.LastIndex(email, "@")
	if atIdx < 0 {
		return false
	}
	domain := strings.ToLower(email[atIdx+1:])
	for _, d := range strings.Split(raw, ",") {
		if strings.TrimSpace(strings.ToLower(d)) == domain {
			return true
		}
	}
	return false
}

type socialProviderMeta struct {
	Name  string
	Label string
	Icon  template.HTML
}

var knownProviders = []socialProviderMeta{
	{Name: "github", Label: "GitHub", Icon: `<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M12 2C6.48 2 2 6.58 2 12.26c0 4.53 2.87 8.37 6.84 9.73.5.09.68-.22.68-.49l-.01-1.71c-2.78.62-3.37-1.37-3.37-1.37-.45-1.17-1.11-1.48-1.11-1.48-.91-.64.07-.63.07-.63 1 .07 1.53 1.06 1.53 1.06.89 1.57 2.34 1.12 2.91.85.09-.66.35-1.12.63-1.38-2.22-.26-4.56-1.14-4.56-5.07 0-1.12.39-2.03 1.03-2.75-.1-.26-.45-1.3.1-2.71 0 0 .84-.28 2.75 1.05A9.4 9.4 0 0 1 12 7.07c.85 0 1.7.12 2.5.34 1.91-1.33 2.75-1.05 2.75-1.05.55 1.41.2 2.45.1 2.71.64.72 1.03 1.63 1.03 2.75 0 3.94-2.34 4.81-4.57 5.06.36.32.68.94.68 1.9l-.01 2.82c0 .27.18.59.69.49A10.27 10.27 0 0 0 22 12.26C22 6.58 17.52 2 12 2z"/></svg>`},
	{Name: "google", Label: "Google", Icon: `<svg viewBox="0 0 24 24" width="16" height="16"><path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/><path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/><path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l3.66-2.84z"/><path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/></svg>`},
	{Name: "discord", Label: "Discord", Icon: `<svg viewBox="0 0 24 24" width="16" height="16" fill="#5865F2"><path d="M20.317 4.37a19.8 19.8 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.74 19.74 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028c.462-.63.874-1.295 1.226-1.994a.076.076 0 0 0-.041-.106 13.107 13.107 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.299 12.299 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.362 1.225 1.993a.076.076 0 0 0 .084.028 19.839 19.839 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.03zM8.02 15.33c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.956-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.956 2.418-2.157 2.418zm7.975 0c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.955-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.946 2.418-2.157 2.418z"/></svg>`},
}

func (h *Handlers) enabledSocialProviders(ctx context.Context) []socialProviderMeta {
	var out []socialProviderMeta
	for _, p := range knownProviders {
		if h.settings.Get(ctx, "social_"+p.Name+"_enabled", "0") == "1" &&
			h.settings.Get(ctx, "social_"+p.Name+"_client_id", "") != "" &&
			h.settings.Get(ctx, "social_"+p.Name+"_client_secret", "") != "" {
			out = append(out, p)
		}
	}
	return out
}

func socialErrMsg(code string) string {
	switch code {
	case "no_account":
		return "No account is linked to this social login. Contact an administrator."
	case "account_disabled":
		return "Your account is disabled."
	case "domain_not_allowed":
		return "Your email domain is not allowed here."
	case "already_linked":
		return "This social account is already linked to a different user."
	case "link_required":
		return "An account with this email already exists. Sign in to it to link your social account."
	case "app_flow":
		return "This browser is signing in to the app. To make an account, try again in 10 minutes."
	case "email_required":
		return "Your social profile does not have a verified email address."
	default:
		return "Social login failed. Please try again."
	}
}

const oauthCookiePrefix = "__Host-gk_oauth_"

func setOAuthCookie(w http.ResponseWriter, name, value string) {
	maxAge := 600
	if value == "" {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{Name: oauthCookiePrefix + name, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

func takeOAuthCookie(w http.ResponseWriter, r *http.Request, name string) string {
	c, err := r.Cookie(oauthCookiePrefix + name)
	if err != nil {
		return ""
	}
	setOAuthCookie(w, name, "")
	value, _ := url.QueryUnescape(c.Value)
	return value
}

func (h *Handlers) GetSocialBegin(w http.ResponseWriter, r *http.Request) {
	provider := chi.URLParam(r, "provider")

	clientID := h.settings.Get(r.Context(), "social_"+provider+"_client_id", "")
	clientSecret := h.settings.Get(r.Context(), "social_"+provider+"_client_secret", "")
	if h.settings.Get(r.Context(), "social_"+provider+"_enabled", "0") != "1" || clientID == "" || clientSecret == "" {
		http.NotFound(w, r)
		return
	}

	state, err := auth.RandomTokenExport(16)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	linkUser := ""
	if r.URL.Query().Get("link") == "1" {
		data, _, _ := h.sessions.Get(r)
		if step := h.nextStep(r.Context(), data); step != "" {
			http.Redirect(w, r, step, http.StatusFound)
			return
		}
		linkUser = data.UserID
	}
	returnTo := ""
	if target := h.redirects.Sanitize(r.URL.Query().Get("redirect_uri")); linkUser == "" && target != "/" {
		returnTo = url.QueryEscape(target)
	}
	setOAuthCookie(w, "state", state)
	setOAuthCookie(w, "link", linkUser)
	setOAuthCookie(w, "oidc", url.QueryEscape(r.URL.Query().Get("oidc_request")))
	setOAuthCookie(w, "redirect", returnTo)

	redirectURI := h.baseURL + "/auth/social/" + provider + "/callback"
	authURL, err := social.AuthURL(provider, clientID, redirectURI, state)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (h *Handlers) GetSocialCallback(w http.ResponseWriter, r *http.Request) {
	provider := chi.URLParam(r, "provider")

	state := takeOAuthCookie(w, r, "state")
	linkUser := takeOAuthCookie(w, r, "link")
	oidcReq := takeOAuthCookie(w, r, "oidc")
	returnTo := takeOAuthCookie(w, r, "redirect")
	if state == "" || state != r.URL.Query().Get("state") {
		http.Redirect(w, r, "/login?social_err=failed", http.StatusFound)
		return
	}

	if linkUser != "" {
		sessData, _, _ := h.sessions.Get(r)
		if step := h.nextStep(r.Context(), sessData); step != "" {
			http.Redirect(w, r, step, http.StatusFound)
			return
		}
		if sessData.UserID != linkUser {
			http.Redirect(w, r, "/devices?social_err=failed", http.StatusFound)
			return
		}
	}

	clientID := h.settings.Get(r.Context(), "social_"+provider+"_client_id", "")
	clientSecret := h.settings.Get(r.Context(), "social_"+provider+"_client_secret", "")
	redirectURI := h.baseURL + "/auth/social/" + provider + "/callback"

	code := r.URL.Query().Get("code")
	accessToken, err := social.ExchangeToken(r.Context(), provider, clientID, clientSecret, code, redirectURI)
	if err != nil {
		http.Redirect(w, r, "/login?social_err=failed", http.StatusFound)
		return
	}

	profile, err := social.FetchProfile(r.Context(), provider, accessToken)
	if err != nil || profile == nil {
		http.Redirect(w, r, "/login?social_err=failed", http.StatusFound)
		return
	}

	if linkUser != "" {
		existing, _ := h.socialAccounts.FindByProvider(r.Context(), provider, profile.ProviderID)
		if existing != nil && existing.UserID != linkUser {
			http.Redirect(w, r, "/devices?social_err=already_linked", http.StatusFound)
			return
		}
		if existing == nil {
			h.socialAccounts.Create(r.Context(), linkUser, provider, profile.ProviderID, profile.Email)
			h.auditLog.Log(r.Context(), "social.linked", linkUser, provider, r.RemoteAddr, "")
		}
		http.Redirect(w, r, "/devices", http.StatusFound)
		return
	}

	account, _ := h.socialAccounts.FindByProvider(r.Context(), provider, profile.ProviderID)
	var userID string
	if account != nil {
		userID = account.UserID
	} else if profile.Email == "" {
		http.Redirect(w, r, "/login?social_err=email_required", http.StatusFound)
		return
	} else {
		existing, _ := h.users.GetByEmail(r.Context(), strings.ToLower(profile.Email))
		if existing != nil {
			link := pendingSocialLink{UserID: existing.ID, Provider: provider, ProviderID: profile.ProviderID, Email: profile.Email, Expires: time.Now().Add(10 * time.Minute).Unix()}
			if err := h.setPendingSocialLink(w, link); err != nil {
				http.Redirect(w, r, "/login?social_err=failed", http.StatusFound)
				return
			}
			target := "/login?social_err=link_required"
			if oidcReq != "" {
				target += "&oidc_request=" + url.QueryEscape(oidcReq)
			}
			if returnTo != "" {
				target += "&redirect_uri=" + url.QueryEscape(returnTo)
			}
			http.Redirect(w, r, target, http.StatusFound)
			return
		} else {
			mode := h.settings.Get(r.Context(), "registration_mode", "disabled")
			if (mode != "open" && mode != "approval") || fromApp(returnTo) || inAppFlow(r) {
				http.Redirect(w, r, "/login?social_err=no_account&redirect_uri="+url.QueryEscape(returnTo), http.StatusFound)
				return
			}
			if !h.registrationDomainAllowed(r, profile.Email) {
				http.Redirect(w, r, "/login?social_err=domain_not_allowed", http.StatusFound)
				return
			}
			if mode == "approval" {
				newID, err := h.users.CreatePending(r.Context(), strings.ToLower(profile.Email), "")
				if err != nil {
					http.Redirect(w, r, "/login?social_err=failed", http.StatusFound)
					return
				}
				h.socialAccounts.Create(r.Context(), newID, provider, profile.ProviderID, profile.Email)
				h.auditLog.Log(r.Context(), "user.pending", newID, "", r.RemoteAddr, "social:"+provider)
				http.Redirect(w, r, "/register?pending=1", http.StatusFound)
				return
			}
			newID, err := h.users.Create(r.Context(), strings.ToLower(profile.Email), "", false)
			if err != nil {
				http.Redirect(w, r, "/login?social_err=failed", http.StatusFound)
				return
			}
			h.socialAccounts.Create(r.Context(), newID, provider, profile.ProviderID, profile.Email)
			h.auditLog.Log(r.Context(), "user.registered", newID, "", r.RemoteAddr, "social:"+provider)
			userID = newID
		}
	}

	user, _ := h.users.GetByID(r.Context(), userID)
	if user == nil || user.Disabled {
		http.Redirect(w, r, "/login?social_err=account_disabled", http.StatusFound)
		return
	}

	if strings.EqualFold(profile.Email, user.Email) {
		h.users.MarkEmailVerified(r.Context(), userID)
	}

	sd := auth.SessionData{UserID: userID, OIDCRequestID: oidcReq, RedirectURI: returnTo, LoginMethod: socialMethodPrefix + provider}
	if user.TOTPEnabled && !h.trustedDevices.IsTrusted(r, userID) {
		sd.PendingTOTP = true
		h.sessions.Create(w, r, sd)
		http.Redirect(w, r, "/login/totp", http.StatusFound)
		return
	}
	sessID, _ := h.sessions.Create(w, r, sd)
	h.completeFactorLogin(w, r, sessID, &sd)
}

func (h *Handlers) PostSocialDisconnect(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	sessData, _, _ := h.sessions.Get(r)
	if sessData == nil || sessData.UserID == "" {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	id := chi.URLParam(r, "id")
	user, _ := h.users.GetByID(r.Context(), sessData.UserID)
	socialCount := h.socialAccounts.CountByUser(r.Context(), sessData.UserID)
	hasPassword := user != nil && user.PasswordHash != ""
	if !hasPassword && socialCount <= 1 {
		http.Redirect(w, r, "/devices", http.StatusFound)
		return
	}
	if removed, _ := h.socialAccounts.Delete(r.Context(), sessData.UserID, id); removed {
		h.auditLog.Log(r.Context(), "social.unlinked", sessData.UserID, "", r.RemoteAddr, id)
	}
	http.Redirect(w, r, "/devices", http.StatusFound)
}
