package client

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aronnaxlin/hop/internal/server"
)

// Hop is one agent's way into one server.
type Hop struct {
	Server string // hopd: https://s.example.com
	Token  string
	CAFile string // for tests and private CAs
	// Connect, if set, is host:port to reach Server at instead of its DNS.
	Connect string
}

func (h Hop) API() *API { return &API{Base: strings.TrimRight(h.Server, "/"), Token: h.Token} }

// Request is a tunnel to open.
type Request struct {
	Local  string        // PORT or HOST:PORT
	Name   string        // the subdomain; random if empty
	TTL    time.Duration // how long; the server's default if 0
	Public bool          // no basic auth
}

// Tunnel is one that's up.
type Tunnel struct {
	Name     string    `json:"name"`
	URL      string    `json:"url"`
	Local    string    `json:"local"`
	User     string    `json:"user,omitempty"`
	Password string    `json:"password,omitempty"`
	Expires  time.Time `json:"expires"`
}

// ErrKilled: the tunnel was ended on the server (the panel, `hop kill`).
var ErrKilled = errors.New("tunnel was closed on the server")

// Open opens a tunnel and returns once it's up. It runs until ctx ends, it
// expires, or it's ended on the server; done then gets why (ErrExpired,
// ErrKilled, or ctx's error).
func (h Hop) Open(ctx context.Context, req Request) (Tunnel, <-chan error, error) {
	api := h.API()
	who, err := api.WhoAmI(ctx)
	if err != nil {
		return Tunnel{}, nil, fmt.Errorf("asking the server: %w", err)
	}
	local := req.Local
	if _, err := strconv.Atoi(local); err == nil {
		local = net.JoinHostPort("127.0.0.1", local)
	}
	if _, _, err := net.SplitHostPort(local); err != nil {
		return Tunnel{}, nil, fmt.Errorf("bad local address %q: want PORT or HOST:PORT", req.Local)
	}
	name := req.Name
	if name == "" {
		name = server.RandomName(6)
	} else if !server.ValidName(name) {
		return Tunnel{}, nil, fmt.Errorf("bad name %q: lowercase letters, digits and -, at most 32", name)
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl, _ = time.ParseDuration(who.DefaultTTL)
	}
	if ttl <= 0 {
		ttl = 2 * time.Hour
	}
	t := Tunnel{Name: name, URL: "https://" + name + "." + who.TunnelDomain, Local: local, Expires: time.Now().Add(ttl)}
	if max, err := time.ParseDuration(who.MaxTTL); err == nil && ttl > max {
		t.Expires = time.Now().Add(max) // the server would cap it anyway
	}
	if !req.Public {
		t.User, t.Password = "hop", password()
	}
	o := TunnelOptions{Server: h.Server, CAFile: h.CAFile, Connect: h.Connect, Token: h.Token,
		Name: name, Local: local, Expires: t.Expires, User: t.User, Password: t.Password}

	ctx, cancel := context.WithCancelCause(ctx)
	ready := make(chan struct{})
	ran := make(chan error, 1)
	go func() { ran <- RunTunnel(ctx, o, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-ran:
		cancel(nil)
		if err == nil {
			err = errors.New("tunnel ended before it started")
		}
		return Tunnel{}, nil, err
	}

	done := make(chan error, 1)
	go h.watch(ctx, cancel, api, name)
	go func() {
		err := <-ran
		if errors.Is(context.Cause(ctx), ErrKilled) {
			err = ErrKilled
		}
		cancel(nil)
		done <- err
	}()
	return t, done, nil
}

// watch ends the tunnel when the server no longer lists it.
func (h Hop) watch(ctx context.Context, cancel context.CancelCauseFunc, api *API, name string) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
		ts, err := api.Tunnels(ctx, false)
		if err != nil {
			continue
		}
		if !slices.ContainsFunc(ts, func(t server.TunnelResponse) bool { return t.Name == name }) {
			cancel(ErrKilled)
			return
		}
	}
}

func password() string {
	b := make([]byte, 12)
	rand.Read(b)
	const chars = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return string(b)
}
