// Package e2e runs hopd and hop's tunnels together in one process.
package e2e

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aronnaxlin/hop/internal/client"
	"github.com/aronnaxlin/hop/internal/hopd"
	"github.com/aronnaxlin/hop/internal/server"
	"github.com/aronnaxlin/hop/internal/store"
)

func TestMain(m *testing.M) {
	client.SetLog(nil)
	m.Run()
}

type env struct {
	st      *store.Store
	srv     *server.Server
	api     *client.API
	public  string // hopd's base URL
	token   string
	backend string // host:port
}

func testConfig() server.Config {
	return server.Config{
		TunnelDomain: "t.test", PublicHost: "s.test",
		DefaultTTL: time.Hour, MaxTTL: 24 * time.Hour, LinkTTL: time.Hour,
	}
}

// run starts a hopd as the binary would, and waits for it.
func run(t *testing.T, o hopd.Options) hopd.Running {
	t.Helper()
	if o.DB == "" {
		o.DB = t.TempDir() + "/hop.db"
	}
	o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	ready := make(chan hopd.Running, 1)
	o.Ready = func(r hopd.Running) { ready <- r }
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 1)
	go func() { errs <- hopd.Run(ctx, o) }()
	t.Cleanup(func() { cancel(); <-errs })
	select {
	case r := <-ready:
		return r
	case err := <-errs:
		t.Fatalf("hopd: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("hopd didn't start")
	}
	panic("unreachable")
}

func backend(t *testing.T) string {
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from %s", r.URL.Path)
	}))
	t.Cleanup(b.Close)
	return strings.TrimPrefix(b.URL, "http://")
}

// start runs hopd over plain HTTP, as it runs behind a proxy.
func start(t *testing.T) *env {
	t.Helper()
	r := run(t, hopd.Options{Server: testConfig(), HTTP: "127.0.0.1:0"})
	e := &env{st: r.Store, srv: r.Server, public: "http://" + r.HTTP, backend: backend(t)}
	var err error
	e.token, err = e.st.AddAgent(context.Background(), "tester", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e.api = &client.API{Base: e.public, Token: e.token}
	return e
}

func (e *env) options(name string) client.TunnelOptions {
	return client.TunnelOptions{
		Server: e.public, Token: e.token,
		Name: name, Local: e.backend, Expires: time.Now().Add(time.Hour),
	}
}

// open runs a tunnel until the test ends, and waits for it.
func (e *env) open(t *testing.T, o client.TunnelOptions) (stop func(), done <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	errs := make(chan error, 1)
	go func() { errs <- client.RunTunnel(ctx, o, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-errs:
		cancel()
		t.Fatalf("tunnel didn't start: %v", err)
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("tunnel didn't start in time")
	}
	t.Cleanup(cancel)
	return cancel, errs
}

func (e *env) get(t *testing.T, name, path string, auth ...string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.public+path, nil)
	req.Host = name + ".t.test"
	if len(auth) == 2 {
		req.SetBasicAuth(auth[0], auth[1])
	}
	// A fresh connection each time, as a new visitor's would be.
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestTunnelServesAndListsAndKills(t *testing.T) {
	e := start(t)
	e.open(t, e.options("demo"))
	if code, body := e.get(t, "demo", "/x"); code != 200 || body != "hello from /x" {
		t.Fatalf("through the tunnel: %d %q", code, body)
	}
	ts, err := e.api.Tunnels(context.Background(), false)
	if err != nil || len(ts) != 1 || ts[0].Name != "demo" || ts[0].URL != "https://demo.t.test" || ts[0].Local != e.backend {
		t.Fatalf("listed: %+v, %v", ts, err)
	}
	if err := e.api.KillTunnel(context.Background(), "demo"); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.get(t, "demo", "/x"); code == 200 {
		t.Fatal("a killed tunnel still serves")
	}
	if ts, _ := e.api.Tunnels(context.Background(), false); len(ts) != 0 {
		t.Fatalf("a killed tunnel is still listed: %+v", ts)
	}
}

func TestBasicAuth(t *testing.T) {
	e := start(t)
	o := e.options("guarded")
	o.User, o.Password = "hop", "secret"
	e.open(t, o)
	if code, _ := e.get(t, "guarded", "/"); code != http.StatusUnauthorized {
		t.Fatalf("without auth: %d", code)
	}
	if code, _ := e.get(t, "guarded", "/", "hop", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", code)
	}
	if code, _ := e.get(t, "guarded", "/", "hop", "secret"); code != 200 {
		t.Fatalf("with auth: %d", code)
	}
}

func TestUnknownTokenRefused(t *testing.T) {
	e := start(t)
	o := e.options("nope")
	o.Token = "hop_wrong"
	err := client.RunTunnel(context.Background(), o, func() { t.Error("started with a wrong token") })
	if err == nil {
		t.Fatal("no error")
	}
}

func TestBadNamesRefused(t *testing.T) {
	e := start(t)
	for _, name := range []string{"www", "Upper"} {
		o := e.options(name)
		err := client.RunTunnel(context.Background(), o, func() { t.Errorf("%s started", name) })
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
	}
}

// The tunnel goes when it expires: the client ends, and so would the server
// even if the client didn't.
func TestExpiry(t *testing.T) {
	e := start(t)
	o := e.options("brief")
	o.Expires = time.Now().Add(1500 * time.Millisecond)
	_, done := e.open(t, o)
	if code, _ := e.get(t, "brief", "/"); code != 200 {
		t.Fatalf("before expiry: %d", code)
	}
	select {
	case err := <-done:
		if err != client.ErrExpired {
			t.Fatalf("ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still running after it expired")
	}

	// A client that ignores its expiry: the server stops giving it visitors.
	o = e.options("stubborn")
	o.Expires = time.Now().Add(time.Hour)
	e.open(t, o)
	e.srv.SetClock(func() time.Time { return time.Now().Add(2 * time.Hour) })
	if code, _ := e.get(t, "stubborn", "/"); code == 200 {
		t.Fatal("served past its expiry")
	}
}

// Asking for longer than the server allows gets the server's longest.
func TestTTLCapped(t *testing.T) {
	e := start(t)
	o := e.options("long")
	o.Expires = time.Now().Add(100 * 24 * time.Hour)
	e.open(t, o)
	ts, _ := e.api.Tunnels(context.Background(), false)
	if len(ts) != 1 || ts[0].Expires.After(time.Now().Add(25*time.Hour)) {
		t.Fatalf("not capped: %+v", ts)
	}
}

func TestLinks(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	l, err := e.api.AddLink(ctx, server.LinkRequest{URL: "https://example.com/a?b=c", MaxVisits: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(l.Short, "https://s.test/") || len(l.Code) != 6 {
		t.Fatalf("short: %+v", l)
	}
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	visit := func(code string) (int, string) {
		res, err := noFollow.Get(e.api.Base + "/" + code)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode, res.Header.Get("Location")
	}
	for i := range 2 {
		if code, loc := visit(l.Code); code != http.StatusFound || loc != "https://example.com/a?b=c" {
			t.Fatalf("visit %d: %d %q", i, code, loc)
		}
	}
	if code, _ := visit(l.Code); code != http.StatusNotFound {
		t.Fatalf("past max visits: %d", code)
	}

	if _, err := e.api.AddLink(ctx, server.LinkRequest{URL: "https://example.com", Code: "mine"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.api.AddLink(ctx, server.LinkRequest{URL: "https://example.com", Code: "mine"}); err == nil {
		t.Fatal("a taken code was given again")
	}
	if _, err := e.api.AddLink(ctx, server.LinkRequest{URL: "javascript:alert(1)"}); err == nil {
		t.Fatal("took a javascript: URL")
	}
	if _, err := e.api.AddLink(ctx, server.LinkRequest{URL: "https://example.com", Code: "brief", TTL: "1s"}); err != nil {
		t.Fatal(err)
	}
	e.srv.SetClock(func() time.Time { return time.Now().Add(time.Minute) })
	if code, _ := visit("brief"); code != http.StatusNotFound {
		t.Fatalf("expired link: %d", code)
	}
	e.srv.SetClock(time.Now)

	if err := e.api.RemoveLink(ctx, "mine"); err != nil {
		t.Fatal(err)
	}
	if code, _ := visit("mine"); code != http.StatusNotFound {
		t.Fatalf("removed link: %d", code)
	}
	bad := &client.API{Base: e.api.Base, Token: "hop_wrong"}
	if _, err := bad.Links(ctx, false); err == nil {
		t.Fatal("a wrong token listed links")
	}
}

func TestPanelAndAdmin(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	res, err := http.Get(e.public + "/_/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(b), `data-t="tab.tunnels"`) || res.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("panel: %d %q", res.StatusCode, res.Header)
	}

	// tester isn't an admin: no agents, no one else's things.
	call := func(token, method, path string) int {
		req, _ := http.NewRequest(method, e.public+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if code := call(e.token, http.MethodGet, "/api/agents"); code != http.StatusForbidden {
		t.Fatalf("non-admin listed agents: %d", code)
	}
	adminToken, err := e.st.AddAgent(ctx, "boss", true, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	admin := &client.API{Base: e.public, Token: adminToken}

	e.open(t, e.options("testers"))
	if _, err := admin.AddLink(ctx, server.LinkRequest{URL: "https://example.com", Code: "bosses"}); err != nil {
		t.Fatal(err)
	}
	if err := e.api.RemoveLink(ctx, "bosses"); err == nil {
		t.Fatal("removed someone else's link")
	}
	if ls, _ := e.api.Links(ctx, true); len(ls) != 0 {
		t.Fatalf("non-admin saw everyone's links: %+v", ls)
	}
	if ts, _ := admin.Tunnels(ctx, true); len(ts) != 1 || ts[0].Owner != "tester" {
		t.Fatalf("admin's view of everyone's tunnels: %+v", ts)
	}
	if code, _ := e.get(t, "testers", "/"); code != 200 {
		t.Fatalf("visit: %d", code)
	}
	if ts, _ := admin.Tunnels(ctx, true); ts[0].Hits != 1 || ts[0].LastVisit.IsZero() {
		t.Fatalf("hits: %+v", ts[0])
	}
	if err := admin.KillTunnel(ctx, "testers"); err != nil {
		t.Fatalf("admin kills any tunnel: %v", err)
	}
	if code := call(adminToken, http.MethodDelete, "/api/agents/boss"); code != http.StatusBadRequest {
		t.Fatalf("admin removed themself: %d", code)
	}
	if code := call(adminToken, http.MethodDelete, "/api/agents/tester"); code != http.StatusNoContent {
		t.Fatalf("remove agent: %d", code)
	}
	if _, err := e.api.Links(ctx, false); err == nil {
		t.Fatal("a removed agent's token still works")
	}
}

func TestUnknownTunnelHost(t *testing.T) {
	e := start(t)
	if code, body := e.get(t, "nobody", "/"); code != http.StatusNotFound || !strings.Contains(body, "expired") {
		t.Fatalf("%d %q", code, body)
	}
}
