package hopd

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/aronnaxlin/hop/internal/server"
)

// CheckOptions say what server to look at, from outside.
type CheckOptions struct {
	PublicHost, TunnelDomain string
	// Scheme is https, or http for a server only reachable plainly.
	Scheme string
	// Connect, if set, is host:port to connect to instead of what DNS says:
	// to check a server before its DNS is in place, or in tests.
	Connect string
	// RootCAs, if set, are trusted instead of the system's.
	RootCAs *x509.CertPool
	Out     io.Writer
}

// Check looks at a running server the way visitors and frpc will, and says
// what it finds. It fails if anything they need is wrong.
func Check(ctx context.Context, o CheckOptions) error {
	c := &checker{o: o}
	probe := "hop-check-" + randomLabel() + "." + o.TunnelDomain

	if o.Connect == "" {
		c.step("DNS "+o.PublicHost, func() (string, error) { return resolve(ctx, o.PublicHost) })
		c.step("DNS "+probe+" (wildcard)", func() (string, error) { return resolve(ctx, probe) })
	}
	if o.Scheme == "https" {
		for _, host := range []string{o.PublicHost, probe} {
			c.step("TLS "+host, func() (string, error) { return c.tls(ctx, host) })
		}
	}
	c.step("hopd answers at "+o.PublicHost, func() (string, error) { return c.health(ctx) })
	c.step("tunnel names reach hopd", func() (string, error) { return c.tunnelMiss(ctx, probe) })
	c.step("frpc's websocket gets through", func() (string, error) { return c.websocket(ctx) })

	if c.failed > 0 {
		return fmt.Errorf("%d check(s) failed", c.failed)
	}
	return nil
}

type checker struct {
	o      CheckOptions
	failed int
}

func (c *checker) step(what string, f func() (string, error)) {
	detail, err := f()
	if err != nil {
		c.failed++
		fmt.Fprintf(c.o.Out, "FAIL  %s: %v\n", what, err)
		return
	}
	fmt.Fprintf(c.o.Out, "ok    %s", what)
	if detail != "" {
		fmt.Fprintf(c.o.Out, ": %s", detail)
	}
	fmt.Fprintln(c.o.Out)
}

func resolve(ctx context.Context, host string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return "", err
	}
	return strings.Join(ips, " "), nil
}

func (c *checker) dial(ctx context.Context, host string) (net.Conn, error) {
	addr := c.o.Connect
	if addr == "" {
		port := "443"
		if c.o.Scheme == "http" {
			port = "80"
		}
		addr = net.JoinHostPort(host, port)
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil || c.o.Scheme != "https" {
		return conn, err
	}
	tc := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: c.o.RootCAs, NextProtos: []string{"http/1.1"}})
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tc, nil
}

func (c *checker) tls(ctx context.Context, host string) (string, error) {
	conn, err := c.dial(ctx, host)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	leaf := conn.(*tls.Conn).ConnectionState().PeerCertificates[0]
	left := time.Until(leaf.NotAfter)
	detail := fmt.Sprintf("%s, %d days left", leaf.Issuer.CommonName, int(left.Hours()/24))
	if left < 14*24*time.Hour {
		return "", fmt.Errorf("certificate expires in %s (%s)", left.Round(time.Hour), detail)
	}
	return detail, nil
}

func (c *checker) client(host string) *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return c.dial(ctx, host) },
			DialContext:    func(ctx context.Context, _, _ string) (net.Conn, error) { return c.dial(ctx, host) },
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *checker) health(ctx context.Context) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.o.Scheme+"://"+c.o.PublicHost+"/api/health", nil)
	res, err := c.client(c.o.PublicHost).Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.Header.Get(server.HeaderHop) == "" {
		return "", fmt.Errorf("got %s from something that isn't hopd: is the proxy pointing at it?", res.Status)
	}
	var info server.Info
	if err := json.NewDecoder(res.Body).Decode(&info); err != nil {
		return "", fmt.Errorf("health: %w", err)
	}
	if info.TunnelDomain != c.o.TunnelDomain {
		return "", fmt.Errorf("hopd says its tunnel domain is %q, not %q", info.TunnelDomain, c.o.TunnelDomain)
	}
	return "hop " + info.Hop, nil
}

func (c *checker) tunnelMiss(ctx context.Context, probe string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.o.Scheme+"://"+probe+"/", nil)
	res, err := c.client(probe).Do(req)
	if err != nil {
		return "", err
	}
	res.Body.Close()
	if res.Header.Get(server.HeaderHop) == "" {
		return "", fmt.Errorf("%s answered %s, not hopd: the proxy doesn't send tunnel names to it", probe, res.Status)
	}
	if res.StatusCode != http.StatusNotFound {
		return "", fmt.Errorf("%s: want 404 for a tunnel that isn't there, got %s", probe, res.Status)
	}
	return "", nil
}

// websocket opens frpc's websocket by hand: a proxy that drops Upgrade
// headers, or Cloudflare with websockets off, fails here.
func (c *checker) websocket(ctx context.Context) (string, error) {
	conn, err := c.dial(ctx, c.o.PublicHost)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	key := make([]byte, 16)
	rand.Read(key)
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nOrigin: %s://%s\r\n\r\n",
		server.FrpWebsocketPath, c.o.PublicHost, base64.StdEncoding.EncodeToString(key), c.o.Scheme, c.o.PublicHost)
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return "", err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSwitchingProtocols {
		return "", fmt.Errorf("want 101 Switching Protocols, got %s", res.Status)
	}
	return "", nil
}

func randomLabel() string {
	const alpha = "abcdefghijkmnpqrstuvwxyz23456789"
	b := make([]byte, 8)
	rand.Read(b)
	for i := range b {
		b[i] = alpha[int(b[i])%len(alpha)]
	}
	return string(b)
}
