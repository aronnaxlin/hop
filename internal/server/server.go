// Package server is hopd: frps's plugin for tunnels, and the short links and
// API behind the public address.
package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	plugin "github.com/fatedier/frp/pkg/plugin/server"

	"github.com/aronnaxlin/hop/internal/store"
)

type Config struct {
	// TunnelDomain is what tunnel names go under: name.TunnelDomain. It may
	// be PublicHost's parent (example.com for s.example.com), for one
	// wildcard certificate over both; then PublicHost's own name is reserved.
	TunnelDomain string
	// PublicHost serves short links, the panel, the API, and frpc's
	// websocket: s.example.com.
	PublicHost string
	// LinkBase is where short links are, https://PublicHost unless set.
	LinkBase   string
	DefaultTTL time.Duration // a tunnel's, when the client asks for none
	MaxTTL     time.Duration // a tunnel's longest
	LinkTTL    time.Duration // a link's, when the client asks for none
	// Frps is frps's vhost HTTP address, such as http://127.0.0.1:8080:
	// visitors to a live tunnel go there.
	Frps string
	// FrpsControl is frps's bind address as a URL, such as
	// http://127.0.0.1:7000: frpc's websocket at PublicHost/~!frp goes there.
	FrpsControl string
}

// FrpsToken is frps's own auth.token. It's the same everywhere: who may
// connect is hopd's to say, by each agent's token.
const FrpsToken = "hop"

// FrpWebsocketPath is where frpc's websocket connects.
const FrpWebsocketPath = "/~!frp"

type Server struct {
	cfg     Config
	st      *store.Store
	log     *slog.Logger
	now     func() time.Time
	proxy   *httputil.ReverseProxy
	control *httputil.ReverseProxy
	// reservedHere is PublicHost's name under TunnelDomain, if it's there.
	reservedHere string

	mu    sync.Mutex
	stats map[string]*stat // by tunnel name, since hopd started

	mcp http.Handler // at PublicHost/mcp, if set
}

// SetMCP serves h at PublicHost/mcp. Call it before Handler.
func (s *Server) SetMCP(h http.Handler) { s.mcp = h }

type stat struct {
	hits int64
	last time.Time
}

func New(cfg Config, st *store.Store, log *slog.Logger) *Server {
	cfg.TunnelDomain = strings.ToLower(cfg.TunnelDomain)
	cfg.PublicHost = strings.ToLower(cfg.PublicHost)
	if cfg.LinkBase == "" {
		cfg.LinkBase = "https://" + cfg.PublicHost
	}
	s := &Server{cfg: cfg, st: st, log: log, now: time.Now, stats: map[string]*stat{}}
	if n, ok := strings.CutSuffix(cfg.PublicHost, "."+cfg.TunnelDomain); ok && !strings.Contains(n, ".") {
		s.reservedHere = n
	}
	if target, err := url.Parse(cfg.FrpsControl); err == nil && cfg.FrpsControl != "" {
		s.control = &httputil.ReverseProxy{
			Rewrite:       func(r *httputil.ProxyRequest) { r.SetURL(target) },
			FlushInterval: -1,
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				http.Error(w, "tunnel server unavailable", http.StatusBadGateway)
			},
		}
	}
	if target, err := url.Parse(cfg.Frps); err == nil && cfg.Frps != "" {
		s.proxy = &httputil.ReverseProxy{
			// Director keeps the X-Forwarded-For the proxy in front set, and adds to it.
			Director: func(r *http.Request) {
				r.URL.Scheme, r.URL.Host = target.Scheme, target.Host
				r.Header.Set("X-Forwarded-Proto", "https")
			},
			FlushInterval: -1,
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				page(w, http.StatusBadGateway, "The tunnel is up, but what it leads to isn't answering.")
			},
		}
	}
	return s
}

// SetClock is for tests.
func (s *Server) SetClock(now func() time.Time) { s.now = now }

var (
	nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)
	codeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// reserved are names no tunnel takes, so they can't pass for something else.
var reservedCodes = map[string]bool{"api": true, "_": true, "mcp": true}

var reserved = map[string]bool{
	"www": true, "api": true, "admin": true, "s": true, "t": true, "hop": true, "mail": true,
	"login": true, "auth": true, "status": true,
}

func ValidName(n string) bool { return nameRe.MatchString(n) && !reserved[n] }

// nameOK is ValidName, and not the public host's own name.
func (s *Server) nameOK(n string) bool { return ValidName(n) && n != s.reservedHere }

const alphabet = "abcdefghijkmnpqrstuvwxyz23456789" // no l, o, 0, 1

// RandomName is a name a person can read out.
func RandomName(n int) string {
	b := make([]byte, n)
	for i := range b {
		k, _ := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		b[i] = alphabet[k.Int64()]
	}
	return string(b)
}

// ---------------------------------------------------------------------------
// frps plugin: Login, NewProxy, CloseProxy, NewWorkConn.

func (s *Server) PluginHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Op      string          `json:"op"`
			Content json.RawMessage `json:"content"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		reason := s.plugin(r.Context(), req.Op, req.Content)
		resp := plugin.Response{Unchange: true}
		if reason != "" {
			resp = plugin.Response{Reject: true, RejectReason: reason}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})
}

// plugin answers one op: "" lets it through, anything else is why not.
func (s *Server) plugin(ctx context.Context, op string, raw json.RawMessage) string {
	now := s.now()
	switch op {
	case plugin.OpLogin:
		var c plugin.LoginContent
		if json.Unmarshal(raw, &c) != nil {
			return "bad login"
		}
		agent, err := s.st.AgentByToken(ctx, c.Metas["token"])
		if err != nil {
			s.log.Warn("login refused", "addr", c.ClientAddress, "hostname", c.Hostname)
			return "unknown token"
		}
		s.log.Info("login", "agent", agent.Name, "addr", c.ClientAddress, "run_id", c.RunID)
		return ""

	case plugin.OpNewProxy:
		var c plugin.NewProxyContent
		if json.Unmarshal(raw, &c) != nil {
			return "bad proxy"
		}
		a, err := s.st.AgentByToken(ctx, c.User.Metas["token"])
		if err != nil {
			return "unknown token"
		}
		agent := a.Name
		if why := s.checkProxy(&c); why != "" {
			s.log.Warn("proxy refused", "agent", agent, "name", c.ProxyName, "why", why)
			return why
		}
		expires := now.Add(s.cfg.DefaultTTL)
		if v := c.Metas["expires"]; v != "" {
			u, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return "bad expires"
			}
			expires = time.Unix(u, 0)
		}
		if limit := now.Add(s.cfg.MaxTTL); expires.After(limit) {
			expires = limit
		}
		if !expires.After(now) {
			return "tunnel expired"
		}
		t := store.Tunnel{
			RunID: c.User.RunID, Name: c.ProxyName, Owner: agent, Local: c.Metas["local"],
			Protected: c.HTTPUser != "", Created: now, Expires: expires,
		}
		if err := s.st.OpenTunnel(ctx, t); err != nil {
			s.log.Error("open tunnel", "err", err)
			return "internal error"
		}
		// A tunnel ended by hand stays ended: OpenTunnel keeps the earlier expiry.
		if live, err := s.st.Live(ctx, c.User.RunID, now); err != nil || !live {
			return "tunnel expired"
		}
		s.log.Info("tunnel", "agent", agent, "name", c.ProxyName, "protected", t.Protected, "expires", expires.Format(time.RFC3339))
		return ""

	case plugin.OpCloseProxy:
		var c plugin.CloseProxyContent
		if json.Unmarshal(raw, &c) == nil {
			if err := s.st.CloseTunnel(ctx, c.User.RunID, c.ProxyName, now); err != nil {
				s.log.Error("close tunnel", "err", err)
			}
		}
		return ""

	}
	return ""
}

// checkProxy keeps tunnels to HTTP under the tunnel domain, named as they ask.
func (s *Server) checkProxy(c *plugin.NewProxyContent) string {
	switch {
	case c.ProxyType != "http":
		return "only http tunnels"
	case len(c.CustomDomains) > 0:
		return "no custom domains"
	case !s.nameOK(c.SubDomain):
		return "bad name"
	case c.ProxyName != c.SubDomain:
		return "proxy name must be the subdomain"
	}
	return ""
}

// ---------------------------------------------------------------------------
// Visitors to NAME.<tunnel domain> go through to frps while the tunnel lives;
// everything else is short links at /{code}, the panel at /_/, the API
// under /api/ and, if set, MCP at /mcp.

func (s *Server) Handler() http.Handler {
	public := s.PublicHandler()
	suffix := "." + s.cfg.TunnelDomain
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		w.Header().Set(HeaderHop, "1")
		// The public host first: it may be under the tunnel domain itself.
		if name, ok := strings.CutSuffix(host, suffix); ok && host != s.cfg.PublicHost {
			s.tunnel(w, r, name)
			return
		}
		// Anything else is the public side, however it's reached (its own
		// name, or an address behind a proxy).
		if r.URL.Path == FrpWebsocketPath && s.control != nil {
			s.control.ServeHTTP(w, r)
			return
		}
		public.ServeHTTP(w, r)
	})
}

func (s *Server) tunnel(w http.ResponseWriter, r *http.Request, name string) {
	if strings.Contains(name, ".") || !s.nameOK(name) || s.proxy == nil {
		page(w, http.StatusNotFound, "No such tunnel.")
		return
	}
	now := s.now()
	live, err := s.st.LiveName(r.Context(), name, now)
	if err != nil {
		page(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	if !live {
		page(w, http.StatusNotFound, "This tunnel doesn't exist, or has closed or expired.")
		return
	}
	s.mu.Lock()
	st := s.stats[name]
	if st == nil {
		st = &stat{}
		s.stats[name] = st
	}
	st.hits++
	st.last = now
	s.mu.Unlock()
	s.proxy.ServeHTTP(w, r)
}

func page(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>hop</title><body style="font:16px system-ui;margin:20vh auto;max-width:32em;padding:0 1em;color:#444">
<p style="font-size:2em;margin:0">%d</p><p>%s</p></body>`, status, msg)
}

// Info is what a server tells anyone who asks: where things are.
type Info struct {
	Hop          string `json:"hop"`
	PublicHost   string `json:"public_host"`
	TunnelDomain string `json:"tunnel_domain"`
	LinkBase     string `json:"link_base"`
	DefaultTTL   string `json:"default_ttl"`
	MaxTTL       string `json:"max_ttl"`
	LinkTTL      string `json:"link_ttl"`
}

// Version is hop's; main sets it at build time.
var Version = "dev"

func (s *Server) Info() Info {
	return Info{Hop: Version, PublicHost: s.cfg.PublicHost, TunnelDomain: s.cfg.TunnelDomain,
		LinkBase: s.cfg.LinkBase, DefaultTTL: s.cfg.DefaultTTL.String(), MaxTTL: s.cfg.MaxTTL.String(), LinkTTL: s.cfg.LinkTTL.String()}
}

// HeaderHop marks every response hopd itself makes or passes on, so a check
// can tell hopd answered and not something in front of it.
const HeaderHop = "X-Hop"

func (s *Server) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/_/", http.StatusFound)
	})
	mux.Handle("GET /_/", panelHandler())
	mux.HandleFunc("GET /{code}", s.redirect)
	// health is public: hopd check and hop login use it to find the server.
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Info())
	})
	mux.HandleFunc("GET /api/whoami", s.auth(func(w http.ResponseWriter, r *http.Request, a store.Agent) {
		info := s.Info()
		writeJSON(w, http.StatusOK, map[string]any{"agent": a.Name, "admin": a.Admin,
			"tunnel_domain": info.TunnelDomain, "public_host": info.PublicHost, "link_base": info.LinkBase,
			"default_ttl": info.DefaultTTL, "max_ttl": info.MaxTTL, "link_ttl": info.LinkTTL})
	}))
	mux.HandleFunc("POST /api/links", s.auth(s.addLink))
	mux.HandleFunc("GET /api/links", s.auth(s.listLinks))
	mux.HandleFunc("DELETE /api/links/{code}", s.auth(s.removeLink))
	mux.HandleFunc("GET /api/tunnels", s.auth(s.listTunnels))
	mux.HandleFunc("DELETE /api/tunnels/{name}", s.auth(s.killTunnel))
	if s.mcp != nil {
		// Explicit methods: "/mcp" alone would clash with "GET /{code}".
		for _, m := range []string{"GET", "POST", "DELETE"} {
			mux.Handle(m+" /mcp", s.mcp)
		}
	}
	mux.HandleFunc("GET /api/agents", s.admin(s.listAgents))
	mux.HandleFunc("POST /api/agents", s.admin(s.addAgent))
	mux.HandleFunc("DELETE /api/agents/{name}", s.admin(s.removeAgent))
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request) {
	code := r.PathValue("code")
	if !codeRe.MatchString(code) {
		http.NotFound(w, r)
		return
	}
	target, err := s.st.Visit(r.Context(), code, s.now())
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "this link doesn't exist or has expired", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

type handler func(w http.ResponseWriter, r *http.Request, agent store.Agent)

// Authenticate is whose bearer token r carries.
func (s *Server) Authenticate(r *http.Request) (store.Agent, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return store.Agent{}, false
	}
	agent, err := s.st.AgentByToken(r.Context(), strings.TrimSpace(token))
	return agent, err == nil
}

func (s *Server) auth(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agent, ok := s.Authenticate(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unknown token")
			return
		}
		h(w, r, agent)
	}
}

func (s *Server) admin(h handler) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request, a store.Agent) {
		if !a.Admin {
			writeError(w, http.StatusForbidden, "admins only")
			return
		}
		h(w, r, a)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

type LinkRequest struct {
	URL       string `json:"url"`
	Code      string `json:"code,omitempty"`
	TTL       string `json:"ttl,omitempty"` // a Go duration, or "never"; empty: the default
	MaxVisits int    `json:"max_visits,omitempty"`
}

type LinkResponse struct {
	store.Link
	Short string `json:"short"`
}

type TunnelResponse struct {
	store.Tunnel
	URL string `json:"url"`
	// Hits and LastVisit count visitors since hopd started.
	Hits      int64     `json:"hits"`
	LastVisit time.Time `json:"last_visit,omitzero"`
}

// Error is an API call's failure, with the HTTP status it answers with.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

var errInternal = &Error{http.StatusInternalServerError, "internal error"}

func writeErr(w http.ResponseWriter, err error) {
	var e *Error
	if !errors.As(err, &e) {
		e = errInternal
	}
	writeJSON(w, e.Status, map[string]string{"error": e.Msg})
}

// Agent is the API as one agent sees it, in process: the HTTP API and the
// MCP endpoint both go through it.
type Agent struct {
	s *Server
	a store.Agent
}

func (s *Server) As(a store.Agent) *Agent { return &Agent{s, a} }

// Who is the agent.
func (ag *Agent) Who() store.Agent { return ag.a }

// scope is whose things a request is about: an admin may ask for everyone's
// ("" here), anyone else only for their own.
func (ag *Agent) scope(everyone bool) string {
	if ag.a.Admin && everyone {
		return ""
	}
	return ag.a.Name
}

// mine is whose things an agent may change: an admin's, anyone's.
func (ag *Agent) mine() string {
	if ag.a.Admin {
		return ""
	}
	return ag.a.Name
}

func (ag *Agent) AddLink(ctx context.Context, req LinkRequest) (LinkResponse, error) {
	s := ag.s
	u, err := url.Parse(req.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return LinkResponse{}, &Error{http.StatusBadRequest, "url must be an absolute http(s) URL"}
	}
	now := s.now()
	l := store.Link{URL: u.String(), Owner: ag.a.Name, Created: now, MaxVisits: max(req.MaxVisits, 0)}
	switch req.TTL {
	case "":
		l.Expires = now.Add(s.cfg.LinkTTL)
	case "never":
	default:
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d <= 0 {
			return LinkResponse{}, &Error{http.StatusBadRequest, `ttl must be a positive duration such as 24h, or "never"`}
		}
		l.Expires = now.Add(d)
	}
	if req.Code != "" {
		if !codeRe.MatchString(req.Code) || reservedCodes[req.Code] {
			return LinkResponse{}, &Error{http.StatusBadRequest, "code may have letters, digits, - and _ (at most 64)"}
		}
		l.Code = req.Code
		err = s.st.AddLink(ctx, l)
	} else {
		for range 5 {
			l.Code = RandomName(6)
			if err = s.st.AddLink(ctx, l); !errors.Is(err, store.ErrExists) {
				break
			}
		}
	}
	if errors.Is(err, store.ErrExists) {
		return LinkResponse{}, &Error{http.StatusConflict, "code taken"}
	}
	if err != nil {
		return LinkResponse{}, errInternal
	}
	s.log.Info("link", "agent", ag.a.Name, "code", l.Code)
	return LinkResponse{Link: l, Short: s.cfg.LinkBase + "/" + l.Code}, nil
}

func (ag *Agent) Links(ctx context.Context, everyone bool) ([]LinkResponse, error) {
	links, err := ag.s.st.Links(ctx, ag.scope(everyone))
	if err != nil {
		return nil, errInternal
	}
	out := make([]LinkResponse, 0, len(links))
	for _, l := range links {
		out = append(out, LinkResponse{Link: l, Short: ag.s.cfg.LinkBase + "/" + l.Code})
	}
	return out, nil
}

func (ag *Agent) RemoveLink(ctx context.Context, code string) error {
	err := ag.s.st.RemoveLink(ctx, code, ag.mine())
	if errors.Is(err, store.ErrNotFound) {
		return &Error{http.StatusNotFound, "no such link of yours"}
	}
	if err != nil {
		return errInternal
	}
	return nil
}

func (ag *Agent) Tunnels(ctx context.Context, everyone bool) ([]TunnelResponse, error) {
	s := ag.s
	ts, err := s.st.Tunnels(ctx, ag.scope(everyone), s.now())
	if err != nil {
		return nil, errInternal
	}
	out := make([]TunnelResponse, 0, len(ts))
	s.mu.Lock()
	for _, t := range ts {
		tr := TunnelResponse{Tunnel: t, URL: "https://" + t.Name + "." + s.cfg.TunnelDomain}
		if st := s.stats[t.Name]; st != nil && !st.last.Before(t.Created) {
			tr.Hits, tr.LastVisit = st.hits, st.last
		}
		out = append(out, tr)
	}
	s.mu.Unlock()
	return out, nil
}

func (ag *Agent) KillTunnel(ctx context.Context, name string) error {
	err := ag.s.st.Expire(ctx, name, ag.mine(), ag.s.now())
	if errors.Is(err, store.ErrNotFound) {
		return &Error{http.StatusNotFound, "no such live tunnel of yours"}
	}
	if err != nil {
		return errInternal
	}
	ag.s.log.Info("tunnel killed", "agent", ag.a.Name, "name", name)
	return nil
}

func all(r *http.Request) bool { return r.URL.Query().Get("all") == "1" }

func (s *Server) addLink(w http.ResponseWriter, r *http.Request, a store.Agent) {
	var req LinkRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad json")
		return
	}
	l, err := s.As(a).AddLink(r.Context(), req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, l)
}

func (s *Server) listLinks(w http.ResponseWriter, r *http.Request, a store.Agent) {
	out, err := s.As(a).Links(r.Context(), all(r))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) removeLink(w http.ResponseWriter, r *http.Request, a store.Agent) {
	if err := s.As(a).RemoveLink(r.Context(), r.PathValue("code")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listTunnels(w http.ResponseWriter, r *http.Request, a store.Agent) {
	out, err := s.As(a).Tunnels(r.Context(), all(r))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) killTunnel(w http.ResponseWriter, r *http.Request, a store.Agent) {
	if err := s.As(a).KillTunnel(r.Context(), r.PathValue("name")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request, _ store.Agent) {
	agents, err := s.st.Agents(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if agents == nil {
		agents = []store.Agent{}
	}
	writeJSON(w, http.StatusOK, agents)
}

func (s *Server) addAgent(w http.ResponseWriter, r *http.Request, by store.Agent) {
	var req struct {
		Name  string `json:"name"`
		Admin bool   `json:"admin"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad json")
		return
	}
	if !ValidName(req.Name) {
		writeError(w, http.StatusBadRequest, "name: lowercase letters, digits and -, at most 32")
		return
	}
	token, err := s.st.AddAgent(r.Context(), req.Name, req.Admin, s.now())
	if errors.Is(err, store.ErrExists) {
		writeError(w, http.StatusConflict, "name taken")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.log.Info("agent added", "by", by.Name, "name", req.Name, "admin", req.Admin)
	writeJSON(w, http.StatusCreated, map[string]string{"name": req.Name, "token": token})
}

func (s *Server) removeAgent(w http.ResponseWriter, r *http.Request, by store.Agent) {
	name := r.PathValue("name")
	if name == by.Name {
		writeError(w, http.StatusBadRequest, "can't remove yourself")
		return
	}
	err := s.st.RemoveAgent(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such agent")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.log.Info("agent removed", "by", by.Name, "name", name)
	w.WriteHeader(http.StatusNoContent)
}
