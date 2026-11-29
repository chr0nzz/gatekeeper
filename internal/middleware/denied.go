package middleware

import (
	"html/template"
	"log/slog"
	"net/http"
	"strings"
)

type deniedData struct {
	App     string
	AskURL  string
	HomeURL string
}

var deniedTmpl = template.Must(template.New("denied").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>No key{{if .App}} for {{.App}}{{end}} - GateKeeper</title>
<style>
:root{--bg:#f3f8f6;--glow:#d5f0e6;--ink:#0a1f1c;--mu:#52706a;--ac:#0b7f66;--ai:#fff;--li:#b4ccc5;--bad:#c0392f;color-scheme:light dark}
@media(prefers-color-scheme:dark){:root{--bg:#0a1a1c;--glow:#0f3231;--ink:#eafaf6;--mu:#93b3af;--ac:#5ee6c4;--ai:#04201a;--li:#33565a;--bad:#ff7d73}}
*{box-sizing:border-box;margin:0}
body{min-height:100vh;display:grid;place-items:center;padding:24px;background:radial-gradient(circle at 50% 40%,var(--glow) 0,var(--bg) 620px);color:var(--ink);font:17px/1.5 'Schibsted Grotesk',-apple-system,BlinkMacSystemFont,system-ui,sans-serif}
main{width:100%;max-width:410px;display:grid;gap:16px}
h1{font-size:46px;line-height:1.02;letter-spacing:-.035em;font-weight:800;overflow-wrap:anywhere}
h1 span{color:var(--mu)}p{color:var(--mu)}
a{display:flex;align-items:center;justify-content:center;min-height:54px;border-radius:14px;font-weight:700;text-decoration:none;color:var(--ink);box-shadow:inset 0 0 0 1.5px var(--li)}
a.main{background:var(--ac);color:var(--ai);box-shadow:none}
a:focus-visible{outline:2px solid var(--ac);outline-offset:3px}
</style>
</head>
<body>
<main>
<svg width="72" height="72" viewBox="0 0 32 32" aria-hidden="true"><path d="M16 3H21A8 8 0 0 1 29 11V21A8 8 0 0 1 21 29H11A8 8 0 0 1 3 21V11A8 8 0 0 1 11 3Z" fill="none" stroke="var(--bad)" stroke-width="2.8" stroke-dasharray="4.513 3.009" stroke-dashoffset="2.257"/><g transform="translate(16 16)" fill="var(--bad)"><circle cy="-3.4" r="4.2"/><path d="M-2-1h4l1.7 9.5h-7.4z"/></g></svg>
<h1>No key<br><span>{{if .App}}for {{.App}}{{else}}for this app{{end}}</span></h1>
<p>You are signed in, but nobody has given you a key to this app.</p>
{{if .AskURL}}<a class="main" href="{{.AskURL}}">Ask for a key</a>{{end}}
<a href="{{.HomeURL}}">Go to your apps</a>
</main>
</body>
</html>
`))

func writeDenied(w http.ResponseWriter, r *http.Request, data deniedData) {
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	if err := deniedTmpl.Execute(w, data); err != nil {
		slog.Error("write denied page failed", "err", err)
	}
}
