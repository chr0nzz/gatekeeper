package templates

import (
	"fmt"
	"hash/fnv"
	"html/template"
	"io/fs"
	"math"
	"net/http"
	"strings"
	"time"
)

// Renderer renders page templates from an fs.FS.
type Renderer struct {
	fsys      fs.FS
	index     map[string]string
	userBase  string
	adminBase string
}

var funcMap = template.FuncMap{
	"timeago": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		d := time.Since(t)
		switch {
		case d < 2*time.Minute:
			return "just now"
		case d < time.Hour:
			return fmt.Sprintf("%dm ago", int(d.Minutes()))
		case d < 24*time.Hour:
			return fmt.Sprintf("%dh ago", int(d.Hours()))
		default:
			days := int(math.Round(d.Hours() / 24))
			return fmt.Sprintf("%dd ago", days)
		}
	},
	"dict": func(pairs ...interface{}) map[string]interface{} {
		out := map[string]interface{}{}
		for i := 0; i+1 < len(pairs); i += 2 {
			if key, ok := pairs[i].(string); ok {
				out[key] = pairs[i+1]
			}
		}
		return out
	},
	"hue": func(name string) int {
		sum := fnv.New32a()
		sum.Write([]byte(name))
		return int(sum.Sum32()%24) * 15
	},
	"initial": func(name string) string {
		for _, r := range name {
			return strings.ToUpper(string(r))
		}
		return "?"
	},
	"add": func(a, b int) int { return a + b },
	"clock": func(ts int64) string {
		return time.Unix(ts, 0).Format("15:04")
	},
	"unixtime": func(ts int64) time.Time {
		return time.Unix(ts, 0)
	},
	"unixdate": func(ts int64) string {
		return time.Unix(ts, 0).Format("2006-01-02")
	},
	"formatdate": func(t time.Time) string {
		return t.Format("2006-01-02")
	},
	"formatSize": func(bytes int64) string {
		const unit = 1024
		if bytes < unit {
			return fmt.Sprintf("%d B", bytes)
		}
		div, exp := int64(unit), 0
		for n := bytes / unit; n >= unit; n /= unit {
			div *= unit
			exp++
		}
		return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
	},
	"formatBackupTime": func(unix int64) string {
		return time.Unix(unix, 0).UTC().Format("2006-01-02 15:04:05 UTC")
	},
}

// New builds a Renderer from the templates under templateRoot in fsys.
func New(fsys fs.FS, templateRoot string) (*Renderer, error) {
	r := &Renderer{
		fsys:  fsys,
		index: make(map[string]string),
	}
	err := fs.WalkDir(fsys, templateRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		r.index[d.Name()] = path
		return nil
	})
	if err != nil {
		return nil, err
	}
	r.userBase = r.index["base.html"]
	r.adminBase = r.index["admin_base.html"]
	return r, nil
}

// Render writes the named template to w, including only the correct base layout.
func (r *Renderer) Render(w http.ResponseWriter, name string, data interface{}) {
	path, ok := r.index[name]
	if !ok {
		http.Error(w, "template not found: "+name, http.StatusInternalServerError)
		return
	}

	files := r.filesFor(name, path)
	tmpl, err := template.New("").Funcs(funcMap).ParseFS(r.fsys, files...)
	if err != nil {
		http.Error(w, "template parse error: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := tmpl.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, "template render error: "+err.Error(), http.StatusInternalServerError)
	}
}

func (r *Renderer) filesFor(name, path string) []string {
	if isStandalone(name) {
		return []string{r.userBase, path}
	}
	if strings.Contains(path, "/admin/") {
		return []string{r.adminBase, path}
	}
	return []string{r.userBase, path}
}

func isStandalone(name string) bool {
	return name == "admin_login.html" || name == "admin_totp.html" || name == "admin_setup.html"
}
