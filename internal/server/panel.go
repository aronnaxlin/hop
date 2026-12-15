package server

import (
	"embed"
	"net/http"
)

//go:embed panel/index.html
var panelFS embed.FS

// panelHandler serves the panel at /_/. It's static: it signs in with an
// agent's token, kept in the browser, and uses the API like hop does.
func panelHandler() http.Handler {
	page, _ := panelFS.ReadFile("panel/index.html")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_/" {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-cache")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Write(page)
	})
}
