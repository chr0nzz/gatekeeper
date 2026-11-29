package queries

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

const maxForwardApps = 500

var (
	ErrAppNotFound = errors.New("app not found")
	ErrAppOpen     = errors.New("app is open to everyone")
)

// SharedRuleError reports the other apps that a change to a rule would affect.
type SharedRuleError struct {
	Apps []string
}

func (e *SharedRuleError) Error() string {
	return "rule is shared with " + strings.Join(e.Apps, ", ")
}

// App is an OIDC client or a site behind forward-auth.
type App struct {
	Key        string
	Kind       string
	ID         string
	Name       string
	Host       string
	LaunchURL  string
	HasIcon    bool
	IconURL    string
	IconPath   string
	PolicyID   string
	PolicyName string
	Hidden     bool
	LastAt     int64
	LastUser   string
}

// AppStore lists apps and decides who holds a key to them.
type AppStore struct {
	db *sql.DB
}

// NewAppStore creates an AppStore.
func NewAppStore(db *sql.DB) *AppStore {
	return &AppStore{db: db}
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

const appSelect = `
	SELECT a.key, a.kind, a.id, a.name, a.host, a.uris, a.icon_size, a.icon_url, a.policy_id, COALESCE(p.name,''), a.hidden,
	       COALESCE(la.last_at,0), COALESCE(NULLIF(u.display_name,''), u.email, '')
	FROM (
		SELECT 'oidc:'||client_id AS key, 'oidc' AS kind, client_id AS id, name, '' AS host, redirect_uris AS uris,
		       COALESCE(LENGTH(icon_data),0) AS icon_size, icon_url, policy_id, hidden FROM oidc_clients
		UNION ALL
		SELECT 'fa:'||id, 'forward', id, name, host, '', COALESCE(LENGTH(icon_data),0), icon_url, policy_id, hidden FROM forward_apps
	) a
	LEFT JOIN policies p ON p.id=a.policy_id
	LEFT JOIN app_access la ON la.app_key=a.key AND la.rowid=(
		SELECT rowid FROM app_access WHERE app_key=a.key ORDER BY last_at DESC LIMIT 1)
	LEFT JOIN users u ON u.id=la.user_id`

func listApps(ctx context.Context, q querier, where string, args ...any) ([]App, error) {
	rows, err := q.QueryContext(ctx, appSelect+where+` ORDER BY a.name COLLATE NOCASE`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []App
	for rows.Next() {
		var a App
		var uris string
		var iconSize int
		if err := rows.Scan(&a.Key, &a.Kind, &a.ID, &a.Name, &a.Host, &uris, &iconSize, &a.IconURL, &a.PolicyID, &a.PolicyName, &a.Hidden, &a.LastAt, &a.LastUser); err != nil {
			return nil, err
		}
		a.LaunchURL = launchURL(a.Host, uris)
		if a.HasIcon = iconSize > 0; a.HasIcon {
			a.IconPath = fmt.Sprintf("/app-icon/%s?v=%d", url.PathEscape(a.Key), iconSize)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func launchURL(host, uris string) string {
	if host != "" {
		return "https://" + host
	}
	var list []string
	json.Unmarshal([]byte(uris), &list)
	for _, raw := range list {
		if u, err := url.Parse(raw); err == nil && u.Host != "" && (u.Scheme == "https" || u.Scheme == "http") {
			return u.Scheme + "://" + u.Host
		}
	}
	return ""
}

// List returns every app by name.
func (s *AppStore) List(ctx context.Context) ([]App, error) {
	return listApps(ctx, s.db, "")
}

// Get returns one app, or ErrAppNotFound.
func (s *AppStore) Get(ctx context.Context, key string) (*App, error) {
	return getApp(ctx, s.db, key)
}

func getApp(ctx context.Context, q querier, key string) (*App, error) {
	apps, err := listApps(ctx, q, ` WHERE a.key=?`, key)
	if err != nil {
		return nil, err
	}
	if len(apps) == 0 {
		return nil, ErrAppNotFound
	}
	return &apps[0], nil
}

// ForwardHost returns the key and rule of the forward-auth app on host. The key is empty when the host is unknown.
func (s *AppStore) ForwardHost(ctx context.Context, host string) (key, policyID string, err error) {
	var id string
	err = s.db.QueryRowContext(ctx, `SELECT id, policy_id FROM forward_apps WHERE host=?`, host).Scan(&id, &policyID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	return "fa:" + id, policyID, nil
}

// Discover records a forward-auth app the first time its host is seen.
func (s *AppStore) Discover(ctx context.Context, host string) (string, error) {
	name, _, _ := strings.Cut(host, ".")
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO forward_apps (id, host, name, created_at)
		 SELECT ?,?,?,? WHERE (SELECT COUNT(*) FROM forward_apps) < ?`,
		uuid.New().String(), host, name, time.Now().Unix(), maxForwardApps)
	if err != nil {
		return "", err
	}
	key, _, err := s.ForwardHost(ctx, host)
	return key, err
}

// Touch records that a user opened an app.
func (s *AppStore) Touch(ctx context.Context, userID, key string) error {
	now := time.Now().Unix()
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO app_access (user_id, app_key, last_at) VALUES (?,?,?)
		 ON CONFLICT(user_id, app_key) DO UPDATE SET last_at=excluded.last_at`,
		userID, key, now); err != nil || !strings.HasPrefix(key, "fa:") {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO app_opens (user_id, app_key, slot, at) VALUES (?,?,?,?)
		 ON CONFLICT(user_id, app_key, slot) DO UPDATE SET at=excluded.at`,
		userID, key, now/900, now)
	return err
}

// LastAccess returns when each user last opened each app, by user and then app key.
func (s *AppStore) LastAccess(ctx context.Context) (map[string]map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, app_key, last_at FROM app_access`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int64{}
	for rows.Next() {
		var user, key string
		var at int64
		if err := rows.Scan(&user, &key, &at); err != nil {
			return nil, err
		}
		if out[user] == nil {
			out[user] = map[string]int64{}
		}
		out[user][key] = at
	}
	return out, rows.Err()
}

// Members returns the users of every rule, by rule and then user.
func (s *AppStore) Members(ctx context.Context) (map[string]map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT policy_id, user_id FROM policy_members`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]bool{}
	for rows.Next() {
		var policy, user string
		if err := rows.Scan(&policy, &user); err != nil {
			return nil, err
		}
		if out[policy] == nil {
			out[policy] = map[string]bool{}
		}
		out[policy][user] = true
	}
	return out, rows.Err()
}

// UserApps splits the visible apps into those a user can open and those they cannot.
func (s *AppStore) UserApps(ctx context.Context, userID string) (open, closed []App, err error) {
	apps, err := s.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	members, err := s.Members(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, a := range apps {
		if a.Hidden {
			continue
		}
		if a.PolicyID == "" || members[a.PolicyID][userID] {
			open = append(open, a)
		} else {
			closed = append(closed, a)
		}
	}
	return open, closed, nil
}

// SetPolicy links an app to a rule. An empty rule opens the app to everyone.
func (s *AppStore) SetPolicy(ctx context.Context, key, policyID string) error {
	if policyID != "" {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM policies WHERE id=?`, policyID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("rule %s not found", policyID)
		}
	}
	return setPolicy(ctx, s.db, key, policyID)
}

func setPolicy(ctx context.Context, q querier, key, policyID string) error {
	return updateApp(ctx, q, key, "policy_id=?", policyID)
}

func updateApp(ctx context.Context, q querier, key, set string, args ...any) error {
	kind, id, _ := strings.Cut(key, ":")
	query := `UPDATE forward_apps SET ` + set + ` WHERE id=?`
	if kind == "oidc" {
		query = `UPDATE oidc_clients SET ` + set + ` WHERE client_id=?`
	}
	res, err := q.ExecContext(ctx, query, append(args, id)...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrAppNotFound
	}
	return nil
}

// Update renames an app and sets whether users see it.
func (s *AppStore) Update(ctx context.Context, key, name string, hidden bool) error {
	return updateApp(ctx, s.db, key, "name=?, hidden=?", name, boolInt(hidden))
}

// SetIcon stores an app's icon and where it came from. Empty data removes it.
func (s *AppStore) SetIcon(ctx context.Context, key, iconURL string, data []byte, mime string) error {
	return updateApp(ctx, s.db, key, "icon_url=?, icon_data=?, icon_mime=?", iconURL, data, mime)
}

// Icon returns an app's stored icon.
func (s *AppStore) Icon(ctx context.Context, key string) (data []byte, mime string) {
	kind, id, _ := strings.Cut(key, ":")
	query := `SELECT icon_data, icon_mime FROM forward_apps WHERE id=?`
	if kind == "oidc" {
		query = `SELECT icon_data, icon_mime FROM oidc_clients WHERE client_id=?`
	}
	s.db.QueryRowContext(ctx, query, id).Scan(&data, &mime)
	return data, mime
}

// DeleteForward forgets a forward-auth app. It returns the next time someone opens it.
func (s *AppStore) DeleteForward(ctx context.Context, id string) error {
	for _, q := range []string{
		`DELETE FROM app_access WHERE app_key='fa:'||?`,
		`DELETE FROM app_opens WHERE app_key='fa:'||?`,
		`DELETE FROM key_requests WHERE app_key='fa:'||?`,
		`DELETE FROM forward_apps WHERE id=?`,
	} {
		if _, err := s.db.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	return nil
}

// SetKey gives or takes a key. A mode of "all" or "own" confirms a change that reaches beyond this app.
func (s *AppStore) SetKey(ctx context.Context, key, userID string, give bool, mode string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	app, err := getApp(ctx, tx, key)
	if err != nil {
		return err
	}
	policyID := app.PolicyID
	if policyID == "" {
		if give {
			return nil
		}
		if mode != "own" {
			return ErrAppOpen
		}
		if policyID, err = ownRule(ctx, tx, app); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO policy_members (policy_id, user_id) SELECT ?, id FROM users WHERE pending_approval=0`, policyID); err != nil {
			return err
		}
	} else {
		others, err := listApps(ctx, tx, ` WHERE a.policy_id=? AND a.key!=?`, policyID, key)
		if err != nil {
			return err
		}
		if len(others) > 0 && mode != "all" {
			if mode != "own" {
				shared := &SharedRuleError{}
				for _, o := range others {
					shared.Apps = append(shared.Apps, o.Name)
				}
				return shared
			}
			old := policyID
			if policyID, err = ownRule(ctx, tx, app); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO policy_members (policy_id, user_id) SELECT ?, user_id FROM policy_members WHERE policy_id=?`, policyID, old); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE policies SET inject_username=(SELECT inject_username FROM policies WHERE id=?), inject_password=(SELECT inject_password FROM policies WHERE id=?) WHERE id=?`,
				old, old, policyID); err != nil {
				return err
			}
		}
	}

	if give {
		_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO policy_members (policy_id, user_id) SELECT ?, id FROM users WHERE id=?`, policyID, userID)
		if err == nil {
			_, err = tx.ExecContext(ctx, `DELETE FROM key_requests WHERE user_id=? AND app_key=?`, userID, key)
		}
	} else {
		_, err = tx.ExecContext(ctx, `DELETE FROM policy_members WHERE policy_id=? AND user_id=?`, policyID, userID)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func ownRule(ctx context.Context, tx *sql.Tx, app *App) (string, error) {
	base := strings.Trim(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(app.Name)), "-")
	if base == "" {
		base = "app"
	}
	name := base
	for i := 2; ; i++ {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM policies WHERE name=?`, name).Scan(&n); err != nil {
			return "", err
		}
		if n == 0 {
			break
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
	id := uuid.New().String()
	if _, err := tx.ExecContext(ctx, `INSERT INTO policies (id, name, description, created_at) VALUES (?,?,?,?)`,
		id, name, "Made for "+app.Name, time.Now().Unix()); err != nil {
		return "", err
	}
	return id, setPolicy(ctx, tx, app.Key, id)
}

// KeyRequest is a user asking for a key.
type KeyRequest struct {
	ID        string
	UserID    string
	UserName  string
	AppKey    string
	AppName   string
	Shared    []string
	CreatedAt int64
}

// RequestKey records that a user asked for a key, and reports whether the request is new.
func (s *AppStore) RequestKey(ctx context.Context, userID, key string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO key_requests (id, user_id, app_key, created_at) VALUES (?,?,?,?)`,
		uuid.New().String(), userID, key, time.Now().Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Requested returns the apps a user is waiting for.
func (s *AppStore) Requested(ctx context.Context, userID string) map[string]bool {
	out := map[string]bool{}
	rows, err := s.db.QueryContext(ctx, `SELECT app_key FROM key_requests WHERE user_id=?`, userID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		rows.Scan(&key)
		out[key] = true
	}
	return out
}

// Requests lists the open requests, oldest first.
func (s *AppStore) Requests(ctx context.Context) ([]KeyRequest, error) {
	apps, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT r.id, r.user_id, COALESCE(NULLIF(u.display_name,''), u.email), r.app_key, r.created_at
		 FROM key_requests r JOIN users u ON u.id=r.user_id ORDER BY r.created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KeyRequest
	for rows.Next() {
		var q KeyRequest
		if err := rows.Scan(&q.ID, &q.UserID, &q.UserName, &q.AppKey, &q.CreatedAt); err != nil {
			return nil, err
		}
		policy := ""
		for _, a := range apps {
			if a.Key == q.AppKey {
				q.AppName, policy = a.Name, a.PolicyID
			}
		}
		if q.AppName == "" {
			continue
		}
		for _, a := range apps {
			if policy != "" && a.PolicyID == policy && a.Key != q.AppKey {
				q.Shared = append(q.Shared, a.Name)
			}
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// DeleteRequest removes a request and returns it.
func (s *AppStore) DeleteRequest(ctx context.Context, id string) (userID, key string, err error) {
	err = s.db.QueryRowContext(ctx, `DELETE FROM key_requests WHERE id=? RETURNING user_id, app_key`, id).Scan(&userID, &key)
	return userID, key, err
}

// GetRequest returns the user and app of a request.
func (s *AppStore) GetRequest(ctx context.Context, id string) (userID, key string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT user_id, app_key FROM key_requests WHERE id=?`, id).Scan(&userID, &key)
	return userID, key, err
}
