// Package hopd runs one hop server in one process: the store, frps (on
// loopback only), its plugin, and the public side, over plain HTTP behind a
// proxy or over TLS of its own.
package hopd

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/fatedier/frp/pkg/config"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	frps "github.com/fatedier/frp/server"

	"github.com/aronnaxlin/hop/internal/hopmcp"
	"github.com/aronnaxlin/hop/internal/server"
	"github.com/aronnaxlin/hop/internal/store"
)

// Options say how to run.
type Options struct {
	DB     string
	Server server.Config // Frps and FrpsControl are filled in here
	// HTTP is a plain-HTTP listen address. Without HTTPS, everything is
	// served there, for a proxy in front that does TLS. With HTTPS, it only
	// redirects there.
	HTTP string
	// HTTPS, if set, serves TLS there with Certs.
	HTTPS string
	// Certs gives certificates: for HTTPS, and to Export for a proxy.
	Certs Certs
	Log   *slog.Logger
	// Ready, if set, is told once everything listens.
	Ready func(Running)
}

// Running is a hopd that's up: where it listens, and its parts, for tests
// and tools in the same process.
type Running struct {
	HTTP, HTTPS string
	Server      *server.Server
	Store       *store.Store
}

// Certs is a source of certificates.
type Certs interface {
	// Start gets them ready (an ACME source obtains them here) and keeps
	// them so until ctx ends.
	Start(ctx context.Context) error
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// Run serves until ctx ends.
func Run(ctx context.Context, o Options) error {
	log := o.Log
	if log == nil {
		log = slog.Default()
	}
	if o.HTTP == "" && o.HTTPS == "" {
		return errors.New("nothing to listen on: set an HTTP or HTTPS address")
	}
	if o.HTTPS != "" && o.Certs == nil {
		return errors.New("HTTPS needs certificates")
	}
	st, err := store.Open(o.DB)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if o.Certs != nil {
		// An ACME source may retry for a long time; stopping shouldn't wait.
		started := make(chan error, 1)
		go func() { started <- o.Certs.Start(ctx) }()
		select {
		case err := <-started:
			if err != nil {
				return fmt.Errorf("certificates: %w", err)
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	// The plugin and frps are loopback-only: nothing outside reaches them
	// except through the public side.
	pluginL, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	bind, vhost, err := freePorts()
	if err != nil {
		return err
	}
	cfg := o.Server
	cfg.Frps = "http://127.0.0.1:" + strconv.Itoa(vhost)
	cfg.FrpsControl = "http://127.0.0.1:" + strconv.Itoa(bind)
	srv := server.New(cfg, st, log)
	srv.SetMCP(hopmcp.Remote(srv))

	frpsSvc, err := newFrps(bind, vhost, cfg.TunnelDomain, pluginL.Addr().String())
	if err != nil {
		return fmt.Errorf("frps: %w", err)
	}

	var servers []*http.Server
	errs := make(chan error, 4)
	serve := func(h *http.Server, l net.Listener) {
		servers = append(servers, h)
		go func() {
			if err := h.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				errs <- err
			}
		}()
	}
	serve(&http.Server{Handler: srv.PluginHandler(), ReadHeaderTimeout: 10 * time.Second}, pluginL)
	go frpsSvc.Run(ctx)

	addrs := Running{Server: srv, Store: st}
	handler := srv.Handler()
	if o.HTTPS != "" {
		l, err := net.Listen("tcp", o.HTTPS)
		if err != nil {
			return err
		}
		addrs.HTTPS = l.Addr().String()
		tl := tls.NewListener(l, &tls.Config{
			GetCertificate: o.Certs.GetCertificate,
			NextProtos:     []string{"h2", "http/1.1"},
			MinVersion:     tls.VersionTLS12,
		})
		serve(&http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}, tl)
	}
	if o.HTTP != "" {
		l, err := net.Listen("tcp", o.HTTP)
		if err != nil {
			return err
		}
		addrs.HTTP = l.Addr().String()
		h := handler
		if o.HTTPS != "" {
			h = http.HandlerFunc(redirect)
		}
		serve(&http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}, l)
	}

	go prune(ctx, st, log)
	log.Info("hopd ready", "http", addrs.HTTP, "https", addrs.HTTPS,
		"public_host", cfg.PublicHost, "tunnel_domain", cfg.TunnelDomain)
	if o.Ready != nil {
		o.Ready(addrs)
	}

	select {
	case err = <-errs:
	case <-ctx.Done():
	}
	cancel()
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	for _, h := range servers {
		h.Shutdown(sctx)
	}
	frpsSvc.Close()
	return err
}

func redirect(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusPermanentRedirect)
}

func prune(ctx context.Context, st *store.Store, log *slog.Logger) {
	for {
		if err := st.Prune(ctx, time.Now().Add(-7*24*time.Hour)); err != nil && ctx.Err() == nil {
			log.Error("prune", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

// freePorts finds n loopback ports nothing listens on. frps wants port
// numbers, not listeners; the gap before it binds them is tiny.
func freePorts() (a, b int, err error) {
	var ports [2]int
	for i := range ports {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, 0, err
		}
		defer l.Close()
		ports[i] = l.Addr().(*net.TCPAddr).Port
	}
	return ports[0], ports[1], nil
}

func newFrps(bind, vhost int, tunnelDomain, plugin string) (*frps.Service, error) {
	b, _ := json.Marshal(map[string]any{
		"bindAddr": "127.0.0.1", "bindPort": bind, "proxyBindAddr": "127.0.0.1",
		"vhostHTTPPort": vhost, "subDomainHost": tunnelDomain,
		"auth": map[string]any{"method": "token", "token": server.FrpsToken},
		"log":  map[string]any{"to": "console", "level": "warn", "disablePrintColor": true},
		"httpPlugins": []any{map[string]any{
			"name": "hop", "addr": plugin, "path": "/",
			"ops": []string{"Login", "NewProxy", "CloseProxy"},
		}},
	})
	var cfg v1.ServerConfig
	if err := config.LoadConfigure(b, &cfg, true, "json"); err != nil {
		return nil, err
	}
	if err := cfg.Complete(); err != nil {
		return nil, err
	}
	return frps.NewService(&cfg)
}
