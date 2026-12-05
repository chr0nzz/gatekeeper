package middleware

import (
	"database/sql"
	"encoding/base64"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/audit"
	"github.com/chr0nzz/gatekeeper/internal/auth"
	"github.com/chr0nzz/gatekeeper/internal/db/queries"
)

const touchInterval = 5 * time.Minute

// ForwardAuth is the Traefik ForwardAuth middleware handler.
type ForwardAuth struct {
	sessions     *auth.SessionStore
	handoff      *auth.HandoffStore
	db           *sql.DB
	baseURL      string
	secretKey    string
	cookieDomain string
	policies     *queries.PolicyStore
	groups       *queries.GroupStore
	auditLog     *audit.Logger
	apps         *queries.AppStore
	appHost      func(host string) bool
	touched      touchLimiter
}

// NewForwardAuth creates a ForwardAuth handler.
func NewForwardAuth(sessions *auth.SessionStore, handoff *auth.HandoffStore, db *sql.DB, baseURL, secretKey, cookieDomain string, policies *queries.PolicyStore, groups *queries.GroupStore, auditLog *audit.Logger) *ForwardAuth {
	return &ForwardAuth{
		sessions:     sessions,
		handoff:      handoff,
		db:           db,
		baseURL:      baseURL,
		secretKey:    secretKey,
		cookieDomain: cookieDomain,
		policies:     policies,
		groups:       groups,
		auditLog:     auditLog,
		apps:         queries.NewAppStore(db),
	}
}

// SetAppHosts installs the check for hosts that are recorded as apps when someone opens them.
func (f *ForwardAuth) SetAppHosts(fn func(host string) bool) {
	f.appHost = fn
}

type touchLimiter struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (t *touchLimiter) due(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if now.Sub(t.seen[key]) < touchInterval {
		return false
	}
	if t.seen == nil || len(t.seen) > 10000 {
		t.seen = map[string]time.Time{}
	}
	t.seen[key] = now
	return true
}

var appHostPattern = regexp.MustCompile(`^[a-z0-9_]([a-z0-9._-]*[a-z0-9_])?$`)

// forwardedHost returns the host an app is known by. It reports false for a header that cannot be one.
func forwardedHost(raw string) (string, bool) {
	host := strings.ToLower(strings.TrimSpace(raw))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if net.ParseIP(host) != nil {
		return host, true
	}
	return host, host == "" || appHostPattern.MatchString(host)
}

// openApp finds the app being opened and reports whether its linked rule lets the user in.
func (f *ForwardAuth) openApp(r *http.Request, userID string) (key, policyID string, allowed bool) {
	host, ok := forwardedHost(r.Header.Get("X-Forwarded-Host"))
	if !ok {
		return "", "", false
	}
	if host == "" || host == f.ownHost() {
		return "", "", true
	}
	key, policyID, err := f.apps.ForwardHost(r.Context(), host)
	if err != nil {
		slog.Error("find forward-auth app failed", "host", host, "err", err)
		return "", "", false
	}
	if policyID != "" {
		if ok, err := f.policies.IsUserInPolicyByID(r.Context(), policyID, userID); err != nil || !ok {
			return key, policyID, false
		}
	}
	if key == "" && f.appHost != nil && f.appHost(host) {
		if key, err = f.apps.Discover(r.Context(), host); err != nil {
			slog.Error("record forward-auth app failed", "host", host, "err", err)
		}
	}
	return key, policyID, true
}

func (f *ForwardAuth) ownHost() string {
	u, err := url.Parse(f.baseURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// publicRequest reports whether a request came in through GateKeeper's own address, where the forwarded host is up to the visitor.
func (f *ForwardAuth) publicRequest(r *http.Request) bool {
	u, err := url.Parse(f.baseURL)
	if err != nil {
		return true
	}
	host, ok := forwardedHost(r.Host)
	port := (&url.URL{Host: r.Host}).Port()
	return !ok || (host == f.ownHost() && (port == "" || port == "80" || port == "443" || port == u.Port()))
}

func (f *ForwardAuth) deny(w http.ResponseWriter, r *http.Request, userID, key, detail string) {
	f.auditLog.Log(r.Context(), "forwardauth.denied", userID, r.Header.Get("X-Forwarded-Host"), r.RemoteAddr, detail)
	data := deniedData{HomeURL: f.baseURL}
	if key == "" {
		if host, ok := forwardedHost(r.Header.Get("X-Forwarded-Host")); ok && host != "" {
			key, _, _ = f.apps.ForwardHost(r.Context(), host)
		}
	} else {
		data.AskURL = f.baseURL + "/apps/ask?key=" + url.QueryEscape(key)
	}
	if app, err := f.apps.Get(r.Context(), key); err == nil {
		data.App = app.Name
		if app.Hidden {
			data.AskURL = ""
		}
	}
	writeDenied(w, r, data)
}

// Verify handles GET /auth/verify for Traefik ForwardAuth.
func (f *ForwardAuth) Verify(w http.ResponseWriter, r *http.Request) {
	forwardedURI := r.Header.Get("X-Forwarded-Uri")

	slog.Debug("forwardauth verify",
		"x_forwarded_host", r.Header.Get("X-Forwarded-Host"),
		"x_forwarded_proto", r.Header.Get("X-Forwarded-Proto"),
		"x_forwarded_path", pathOnly(forwardedURI),
		"rule", r.URL.Query().Get("rule"),
		"policy", r.URL.Query().Get("policy"),
	)

	if strings.HasPrefix(forwardedURI, "/_gk/auth") {
		f.handleCallback(w, r, forwardedURI)
		return
	}

	data, _, err := f.sessions.GetForHost(r, sessionHost(r))
	if err != nil || data == nil || data.UserID == "" || data.PendingOTP || data.PendingTOTP {
		login := f.loginURL(r)
		slog.Debug("forwardauth no session, redirecting to login", "login_url", login)
		http.Redirect(w, r, login, http.StatusFound)
		return
	}

	var email, username string
	var forceChange bool
	f.db.QueryRowContext(r.Context(), `SELECT email, force_password_change, COALESCE(username,'') FROM users WHERE id=? AND disabled=0`, data.UserID).Scan(&email, &forceChange, &username)
	if email == "" {
		http.Redirect(w, r, f.loginURL(r), http.StatusFound)
		return
	}
	if forceChange {
		http.Redirect(w, r, f.passwordChangeURL(r), http.StatusFound)
		return
	}

	query, err := url.ParseQuery(r.URL.RawQuery)
	policyName, valid := ruleName(query)
	if err != nil || !valid {
		f.deny(w, r, data.UserID, "", "rule parameter is not valid")
		return
	}
	if policyName != "" {
		ok, err := f.policies.IsUserInPolicy(r.Context(), policyName, data.UserID)
		if err != nil || !ok {
			f.deny(w, r, data.UserID, "", "rule: "+policyName)
			return
		}
	}
	key, linkedPolicy, allowed := f.openApp(r, data.UserID)
	if !allowed {
		f.deny(w, r, data.UserID, key, "linked rule: "+linkedPolicy)
		return
	}
	if host, _ := forwardedHost(r.Header.Get("X-Forwarded-Host")); host != "" && host != f.ownHost() && !f.publicRequest(r) && (policyName != "" || linkedPolicy != "") {
		var injectUser, injectPass string
		f.db.QueryRowContext(r.Context(),
			`SELECT inject_username, inject_password FROM policies WHERE (?!='' AND name=?) OR (?='' AND id=?)`, policyName, policyName, policyName, linkedPolicy,
		).Scan(&injectUser, &injectPass)
		if injectUser != "" && injectPass != "" {
			if plain, err := auth.DecryptSecret(injectPass, []byte(f.secretKey)); err == nil {
				cred := base64.StdEncoding.EncodeToString([]byte(injectUser + ":" + string(plain)))
				w.Header().Set("Authorization", "Basic "+cred)
			}
		}
	}

	if key != "" && f.touched.due(data.UserID+" "+key) {
		f.apps.Touch(r.Context(), data.UserID, key)
	}
	w.Header().Set("X-Auth-User", data.UserID)
	w.Header().Set("X-Auth-Email", email)
	w.Header().Set("X-Auth-Username", username)
	names, err := f.groups.GetUserGroups(r.Context(), data.UserID)
	if err != nil {
		slog.Error("load groups failed", "user_id", data.UserID, "err", err)
	}
	w.Header().Set("X-Auth-Groups", strings.Join(names, ","))
	w.WriteHeader(http.StatusOK)
}

// ruleName returns the rule a proxy asks for. The older name of the parameter still works, but only one may be given.
func ruleName(query url.Values) (name string, valid bool) {
	names := append(query["rule"], query["policy"]...)
	if len(names) == 0 {
		return "", true
	}
	return names[0], len(names) == 1 && names[0] != ""
}

func (f *ForwardAuth) handleCallback(w http.ResponseWriter, r *http.Request, rawURI string) {
	parsed, err := url.Parse(rawURI)
	if err != nil {
		http.Redirect(w, r, f.loginURL(r), http.StatusFound)
		return
	}

	token := parsed.Query().Get("token")
	redirect := parsed.Query().Get("redirect")
	if !isLocalPath(redirect) {
		redirect = "/"
	}

	proto := r.Header.Get("X-Forwarded-Proto")
	host := r.Header.Get("X-Forwarded-Host")
	if proto == "" {
		proto = "https"
	}

	if host == "" {
		http.Redirect(w, r, f.loginURL(r), http.StatusFound)
		return
	}
	userID, from, err := f.handoff.Redeem(r.Context(), token, host)
	if err != nil {
		http.Redirect(w, r, f.loginURL(r), http.StatusFound)
		return
	}

	if _, err := f.sessions.CreateForHost(w, r, auth.SessionData{UserID: userID}, sessionHost(r), from); err != nil {
		http.Redirect(w, r, f.loginURL(r), http.StatusFound)
		return
	}

	f.auditLog.Log(r.Context(), "login.handoff", userID, host, r.RemoteAddr, "")
	http.Redirect(w, r, proto+"://"+host+redirect, http.StatusFound)
}

func sessionHost(r *http.Request) string {
	return strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Host")))
}

func isLocalPath(redirect string) bool {
	return strings.HasPrefix(redirect, "/") &&
		!strings.HasPrefix(redirect, "//") &&
		!strings.HasPrefix(redirect, "/\\")
}

func pathOnly(uri string) string {
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		return uri[:i]
	}
	return uri
}

func (f *ForwardAuth) loginURL(r *http.Request) string {
	proto := r.Header.Get("X-Forwarded-Proto")
	host := r.Header.Get("X-Forwarded-Host")
	uri := r.Header.Get("X-Forwarded-Uri")

	loginURL := f.baseURL + "/login"
	if proto != "" && host != "" {
		original := proto + "://" + host + uri
		loginURL += "?redirect_uri=" + url.QueryEscape(original)
	}
	return loginURL
}

// passwordChangeURL builds the forced password change URL, returning to the protected app afterwards.
func (f *ForwardAuth) passwordChangeURL(r *http.Request) string {
	proto := r.Header.Get("X-Forwarded-Proto")
	host := r.Header.Get("X-Forwarded-Host")
	uri := r.Header.Get("X-Forwarded-Uri")

	target := f.baseURL + "/profile/password?forced=1"
	if proto != "" && host != "" {
		target += "&redirect_uri=" + url.QueryEscape(proto+"://"+host+uri)
	}
	return target
}
