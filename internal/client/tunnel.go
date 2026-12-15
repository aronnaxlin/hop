package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/fatedier/frp/client"
	"github.com/fatedier/frp/client/proxy"
	"github.com/fatedier/frp/pkg/config"
	"github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
	"github.com/fatedier/frp/pkg/policy/security"
	"github.com/fatedier/frp/pkg/util/log"
	golog "github.com/fatedier/golib/log"

	"github.com/aronnaxlin/hop/internal/server"
)

// TunnelOptions say what to expose and where.
type TunnelOptions struct {
	// Server is hopd: https://host[:port], or http://host:port for one
	// without TLS. frpc reaches frps through it, by websocket.
	Server string
	// CAFile, if set, is a PEM file of CAs to trust for Server instead of
	// the system's.
	CAFile string
	// Connect, if set, is host:port to connect to instead of Server's: for
	// a server whose DNS isn't in place yet, and tests. Server still names it.
	Connect string
	Token   string // the agent's
	Name    string // the subdomain
	Local   string // host:port to expose
	Expires time.Time
	// User and Password guard the tunnel with basic auth, unless empty.
	User, Password string
}

func (o TunnelOptions) config() (*v1.ClientCommonConfig, []v1.ProxyConfigurer, error) {
	u, err := url.Parse(o.Server)
	if err != nil || u.Hostname() == "" {
		return nil, nil, fmt.Errorf("bad server %q", o.Server)
	}
	port := u.Port()
	var protocol string
	switch u.Scheme {
	case "https":
		protocol = "wss"
		if port == "" {
			port = "443"
		}
	case "http":
		protocol = "websocket"
		if port == "" {
			port = "80"
		}
	default:
		return nil, nil, fmt.Errorf("server %q: must be https:// or http://", o.Server)
	}
	addr := u.Hostname()
	if o.Connect != "" {
		if addr, port, err = net.SplitHostPort(o.Connect); err != nil {
			return nil, nil, fmt.Errorf("bad connect address %q", o.Connect)
		}
	}
	p, _ := strconv.Atoi(port)
	host, lport, err := net.SplitHostPort(o.Local)
	if err != nil {
		return nil, nil, fmt.Errorf("bad local address %q: %w", o.Local, err)
	}
	lp, err := strconv.Atoi(lport)
	if err != nil {
		return nil, nil, fmt.Errorf("bad local port %q", lport)
	}
	px := map[string]any{
		"name": o.Name, "type": "http", "localIP": host, "localPort": lp, "subdomain": o.Name,
		"metadatas": map[string]string{"expires": strconv.FormatInt(o.Expires.Unix(), 10), "local": o.Local},
	}
	if o.User != "" {
		px["httpUser"], px["httpPassword"] = o.User, o.Password
	}
	all := map[string]any{
		"serverAddr": addr, "serverPort": p,
		"loginFailExit": true,
		"auth":          map[string]any{"method": "token", "token": server.FrpsToken},
		"metadatas":     map[string]string{"token": o.Token},
		"transport": map[string]any{"protocol": protocol, "poolCount": 0,
			"tls": map[string]any{"serverName": u.Hostname(), "trustedCaFile": o.CAFile}},
		"log":     map[string]any{"to": "console", "level": "warn", "disablePrintColor": true},
		"proxies": []any{px},
	}
	b, _ := json.Marshal(all)
	var cfg v1.ClientConfig
	if err := config.LoadConfigure(b, &cfg, true, "json"); err != nil {
		return nil, nil, err
	}
	if err := cfg.ClientCommonConfig.Complete(); err != nil {
		return nil, nil, err
	}
	proxies := make([]v1.ProxyConfigurer, 0, len(cfg.Proxies))
	for _, c := range cfg.Proxies {
		proxies = append(proxies, c.ProxyConfigurer)
	}
	return &cfg.ClientCommonConfig, proxies, nil
}

// SetLog sends frp's warnings to w; nil drops them. frp logs to stdout
// otherwise, where hop prints the URL. Call it once, before any tunnel: frp's
// logger is global.
func SetLog(w io.Writer) {
	level := golog.WarnLevel
	if w == nil {
		w, level = io.Discard, golog.ErrorLevel
	}
	log.Logger = log.Logger.WithOptions(golog.WithOutput(w), golog.WithLevel(level))
}

// RunTunnel keeps the tunnel up until ctx ends or it expires. ready is told
// once frps took it.
func RunTunnel(ctx context.Context, o TunnelOptions, ready func()) error {
	common, proxies, err := o.config()
	if err != nil {
		return err
	}
	unsafe := security.NewUnsafeFeatures(nil)
	configSource := source.NewConfigSource()
	if err := configSource.ReplaceAll(proxies, nil); err != nil {
		return err
	}
	agg := source.NewAggregator(configSource)
	pcs, vcs, err := agg.Load()
	if err != nil {
		return err
	}
	pcs, vcs = config.FilterClientConfigurers(common, pcs, vcs)
	pcs = config.CompleteProxyConfigurers(pcs)
	if _, err := validation.ValidateAllClientConfig(common, pcs, vcs, unsafe); err != nil {
		return err
	}
	svc, err := client.NewService(client.ServiceOptions{Common: common, ConfigSourceAggregator: agg, UnsafeFeatures: unsafe})
	if err != nil {
		return err
	}

	ctx, cancel := context.WithDeadline(ctx, o.Expires)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()

	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	told := false
	for {
		select {
		case err := <-done:
			if err == nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return ErrExpired
			}
			if err == nil {
				return ctx.Err()
			}
			return err
		case <-ctx.Done():
			svc.Close()
			<-done
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return ErrExpired
			}
			return ctx.Err()
		case <-tick.C:
			st, ok := svc.StatusExporter().GetProxyStatus(o.Name)
			if !ok {
				continue
			}
			switch st.Phase {
			case proxy.ProxyPhaseRunning:
				if !told {
					told = true
					if ready != nil {
						ready()
					}
				}
			case proxy.ProxyPhaseStartErr:
				svc.Close()
				<-done
				return fmt.Errorf("server refused the tunnel: %s", st.Err)
			}
		}
	}
}

// ErrExpired: the tunnel ran as long as it was to.
var ErrExpired = errors.New("tunnel expired")
