package admin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"

	gkbackup "github.com/chr0nzz/gatekeeper/internal/backup"
	"github.com/chr0nzz/gatekeeper/internal/db/queries"
	"github.com/go-chi/chi/v5"
)

const sqliteHeader = "SQLite format 3\x00"

// backupProblem says why backups do not work, or nothing when they do.
func (h *Handlers) backupProblem() string {
	if err := gkbackup.Check(h.settings); err != nil {
		return "Backups will fail: " + err.Error() + "."
	}
	if last := gkbackup.LastError(h.settings); last != "" && gkbackup.Enabled(h.settings) {
		return "The last backup failed: " + last + "."
	}
	return ""
}

func (h *Handlers) GetBackups(w http.ResponseWriter, r *http.Request) {
	backups, _ := h.backups.List(r.Context())
	last := ""
	if days, _ := h.backupAge(r.Context()); days >= 0 {
		last = daysAgo(days)
	}

	get := func(k, def string) string { return h.settings.Get(r.Context(), k, def) }

	h.render(w, r, "admin_backups.html", map[string]interface{}{
		"Backups":     backups,
		"Problem":     h.backupProblem(),
		"Last":        last,
		"Long":        len(backups) > 4,
		"StorageType": get("backup_storage", ""),
		"LocalPath":   get("backup_local_path", ""),
		"S3Endpoint":  get("backup_s3_endpoint", ""),
		"S3Bucket":    get("backup_s3_bucket", ""),
		"S3AccessKey": get("backup_s3_access_key", ""),
		"S3Region":    get("backup_s3_region", "us-east-1"),
		"S3Prefix":    get("backup_s3_prefix", "gatekeeper/"),
		"S3PathStyle": get("backup_s3_path_style", "false"),
		"Schedule":    get("backup_schedule", "manual"),
		"Retention":   get("backup_retention", "10"),
		"Error":       r.URL.Query().Get("err"),
		"Success":     r.URL.Query().Get("ok"),
	})
}

func (h *Handlers) PostBackupSettings(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}

	set := func(k, v string) { h.settings.Set(r.Context(), k, v) }

	set("backup_storage", r.FormValue("backup_storage"))
	set("backup_local_path", r.FormValue("backup_local_path"))
	set("backup_s3_endpoint", r.FormValue("backup_s3_endpoint"))
	set("backup_s3_bucket", r.FormValue("backup_s3_bucket"))
	set("backup_s3_access_key", r.FormValue("backup_s3_access_key"))
	if v := r.FormValue("backup_s3_secret_key"); v != "" {
		set("backup_s3_secret_key", v)
	}
	set("backup_s3_region", r.FormValue("backup_s3_region"))
	set("backup_s3_prefix", r.FormValue("backup_s3_prefix"))
	set("backup_s3_path_style", r.FormValue("backup_s3_path_style"))
	set("backup_schedule", r.FormValue("backup_schedule"))
	set("backup_retention", r.FormValue("backup_retention"))

	gkbackup.ClearError(h.settings)
	h.auditLog.Log(r.Context(), "backup.settings_updated", "", h.adminIDFromRequest(r), r.RemoteAddr, "")
	http.Redirect(w, r, h.adminBase+"/backups?ok=Settings+saved", http.StatusSeeOther)
}

func (h *Handlers) PostBackupNow(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}

	if !gkbackup.Enabled(h.settings) {
		http.Redirect(w, r, h.adminBase+"/backups?err=Configure+storage+before+running+a+backup", http.StatusSeeOther)
		return
	}

	if err := gkbackup.Run(r.Context(), h.db, h.dbPath, []byte(h.secretKey), h.settings, h.backups); err != nil {
		http.Redirect(w, r, h.adminBase+"/backups?err="+encodeMsg(err.Error()), http.StatusSeeOther)
		return
	}

	h.auditLog.Log(r.Context(), "backup.created", "", h.adminIDFromRequest(r), r.RemoteAddr, "manual")
	http.Redirect(w, r, h.adminBase+"/backups?ok=Backup+completed+successfully", http.StatusSeeOther)
}

// openBackup fetches a stored backup and returns it encrypted and decrypted.
func (h *Handlers) openBackup(ctx context.Context, rec *queries.Backup) (encrypted, plain []byte, err error) {
	storage := gkbackup.BuildStorage(h.settings)
	if storage == nil {
		return nil, nil, errors.New("storage is not configured")
	}
	if storage.StorageType() != rec.Storage {
		return nil, nil, errors.New("this backup is in a storage that is no longer configured")
	}
	if encrypted, err = storage.Download(ctx, rec.Name); err != nil {
		return nil, nil, err
	}
	if plain, err = gkbackup.Decrypt(encrypted, []byte(h.secretKey)); err != nil {
		return nil, nil, errors.New("the file is corrupt or was made with another SECRET_KEY")
	}
	if !bytes.HasPrefix(plain, []byte(sqliteHeader)) {
		return nil, nil, errors.New("the file is not a valid GateKeeper database")
	}
	return encrypted, plain, nil
}

func (h *Handlers) GetBackupDownload(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	rec, err := h.backups.GetByID(r.Context(), id)
	if err != nil || rec == nil {
		http.NotFound(w, r)
		return
	}

	data, _, err := h.openBackup(r.Context(), rec)
	if err != nil {
		http.Error(w, "Download failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, rec.Name))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Write(data)
}

func (h *Handlers) PostBackupRestore(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}

	id := chi.URLParam(r, "id")
	rec, err := h.backups.GetByID(r.Context(), id)
	if err != nil || rec == nil {
		http.NotFound(w, r)
		return
	}

	_, plain, err := h.openBackup(r.Context(), rec)
	if err != nil {
		http.Redirect(w, r, h.adminBase+"/backups?err="+encodeMsg("Restore failed: "+err.Error()), http.StatusSeeOther)
		return
	}

	restorePath := h.dbPath + ".restore"
	if err := os.WriteFile(restorePath, plain, 0600); err != nil {
		http.Redirect(w, r, h.adminBase+"/backups?err="+encodeMsg("Write failed: "+err.Error()), http.StatusSeeOther)
		return
	}

	h.auditLog.Log(r.Context(), "backup.restored", "", h.adminIDFromRequest(r), r.RemoteAddr, rec.Name)

	http.Redirect(w, r, h.adminBase+"/backups?ok="+encodeMsg(
		"Restore staged. Restart GateKeeper now to complete the restore - the backup is applied automatically on startup. All sessions will be reset.",
	), http.StatusSeeOther)
}

// PostBackupUpload accepts an encrypted backup file, decrypts it, and stages it for restore on next restart.
func (h *Handlers) PostBackupUpload(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}

	if err := r.ParseMultipartForm(64 << 20); err != nil {
		h.showForm(w, r, "upload", "Upload too large or malformed")
		return
	}
	file, _, err := r.FormFile("backup")
	if err != nil {
		h.showForm(w, r, "upload", "No file uploaded")
		return
	}
	defer file.Close()

	encrypted, err := io.ReadAll(file)
	if err != nil {
		h.showForm(w, r, "upload", "Read failed: "+err.Error())
		return
	}

	plain, err := gkbackup.Decrypt(encrypted, []byte(h.secretKey))
	if err != nil {
		h.showForm(w, r, "upload", "Decrypt failed - this backup was not encrypted with the current SECRET_KEY, or the file is corrupt")
		return
	}
	if !bytes.HasPrefix(plain, []byte(sqliteHeader)) {
		h.showForm(w, r, "upload", "Decrypted file is not a valid GateKeeper database")
		return
	}

	if err := os.WriteFile(h.dbPath+".restore", plain, 0600); err != nil {
		h.showForm(w, r, "upload", "Write failed: "+err.Error())
		return
	}

	h.auditLog.Log(r.Context(), "backup.uploaded", "", h.adminIDFromRequest(r), r.RemoteAddr, "")

	http.Redirect(w, r, h.adminBase+"/backups?ok="+encodeMsg(
		"Backup uploaded and staged. Restart GateKeeper now to complete the restore. All sessions will be reset.",
	), http.StatusSeeOther)
}

func (h *Handlers) PostBackupDelete(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}

	id := chi.URLParam(r, "id")
	rec, err := h.backups.GetByID(r.Context(), id)
	if err != nil || rec == nil {
		http.NotFound(w, r)
		return
	}

	storage := gkbackup.BuildStorage(h.settings)
	if storage != nil && storage.StorageType() == rec.Storage {
		storage.Delete(r.Context(), rec.Name)
	}

	h.backups.Delete(r.Context(), id)
	h.auditLog.Log(r.Context(), "backup.deleted", "", h.adminIDFromRequest(r), r.RemoteAddr, rec.Name)
	http.Redirect(w, r, h.adminBase+"/backups?ok=Backup+deleted", http.StatusSeeOther)
}

func encodeMsg(s string) string {
	var out []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			out = append(out, c)
		} else if c == ' ' {
			out = append(out, '+')
		} else {
			out = append(out, '%', "0123456789ABCDEF"[c>>4], "0123456789ABCDEF"[c&0xf])
		}
	}
	return string(out)
}
