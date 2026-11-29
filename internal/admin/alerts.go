package admin

import (
	"context"
	"net"
	"net/http"
	"sort"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/audit"
	"github.com/go-chi/chi/v5"
)

const (
	alarmWindow      = 20 * time.Minute
	alarmTotal       = 20
	alarmPerAddress  = 10
	backupStaleAfter = 7 * 24 * time.Hour
)

type alarm struct {
	Count   int
	Address string
	Tries   int
	Users   []alarmUser
}

type alarmUser struct {
	ID    string
	Name  string
	Tries int
}

// activeAlarm reports a burst of refused sign-ins, or nil when there is none.
func (h *Handlers) activeAlarm(ctx context.Context) *alarm {
	rows, err := h.db.QueryContext(ctx,
		`SELECT COALESCE(a.ip,''), COALESCE(a.user_id,''), COALESCE(NULLIF(u.display_name,''), u.email, '')
		 FROM audit_log a LEFT JOIN users u ON u.id=a.user_id
		 WHERE a.created_at>? AND a.event IN (?,?,?,?)`,
		time.Now().Add(-alarmWindow).Unix(),
		audit.EventLoginFailure, audit.EventAdminLoginFailed, audit.EventOTPFailed, audit.EventTOTPFailed)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := &alarm{}
	byAddress := map[string]int{}
	byUser := map[string]*alarmUser{}
	for rows.Next() {
		var ip, userID, name string
		if rows.Scan(&ip, &userID, &name) != nil {
			continue
		}
		if host, _, err := net.SplitHostPort(ip); err == nil {
			ip = host
		}
		out.Count++
		byAddress[ip]++
		if byAddress[ip] > out.Tries {
			out.Address, out.Tries = ip, byAddress[ip]
		}
		if name != "" {
			if byUser[userID] == nil {
				byUser[userID] = &alarmUser{ID: userID, Name: name}
			}
			byUser[userID].Tries++
		}
	}
	if out.Count < alarmTotal && out.Tries < alarmPerAddress {
		return nil
	}
	for _, u := range byUser {
		out.Users = append(out.Users, *u)
	}
	sort.Slice(out.Users, func(i, j int) bool { return out.Users[i].Tries > out.Users[j].Tries })
	if len(out.Users) > 3 {
		out.Users = out.Users[:3]
	}
	return out
}

// backupAge reports the days since the last backup. It is -1 when there is none, and stale when a reminder is due.
func (h *Handlers) backupAge(ctx context.Context) (days int, stale bool) {
	var last int64
	h.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(created_at),0) FROM backups`).Scan(&last)
	if last == 0 {
		return -1, true
	}
	age := time.Since(time.Unix(last, 0))
	return int(age.Hours() / 24), age > backupStaleAfter
}

func (h *Handlers) PostAskForPasskey(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	user, err := h.users.GetByID(r.Context(), id)
	if err != nil || user == nil {
		http.NotFound(w, r)
		return
	}
	result := "?success=passkey_asked"
	if err := h.mailer.SendPasskeyReminder(r.Context(), user.Email, h.baseURL+"/register/passkey"); err != nil {
		result = "?err=passkey_failed"
	} else {
		h.auditLog.Log(r.Context(), "passkey.asked", id, h.adminIDFromRequest(r), r.RemoteAddr, "")
	}
	http.Redirect(w, r, h.adminBase+"/users/"+id+result, http.StatusSeeOther)
}
