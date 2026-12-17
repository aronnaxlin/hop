package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/letsencrypt/pebble/v2/ca"
	"github.com/letsencrypt/pebble/v2/db"
	"github.com/letsencrypt/pebble/v2/va"
	"github.com/letsencrypt/pebble/v2/wfe"
	"github.com/libdns/libdns"
	"github.com/miekg/dns"

	"github.com/aronnaxlin/hop/internal/client"
	"github.com/aronnaxlin/hop/internal/hopd"
	"github.com/aronnaxlin/hop/internal/server"
)

// tlsEnv is hopd serving TLS itself, reached at its address whatever the
// names say.
type tlsEnv struct {
	addr   string // host:port hopd's HTTPS listens on
	roots  *x509.CertPool
	caFile string
	cfg    server.Config
	token  string
	run    hopd.Running
}

func (e *tlsEnv) check(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	err := hopd.Check(context.Background(), hopd.CheckOptions{
		PublicHost: e.cfg.PublicHost, TunnelDomain: e.cfg.TunnelDomain,
		Scheme: "https", Connect: e.addr, RootCAs: e.roots, Out: &out,
	})
	if err != nil {
		t.Fatalf("check: %v\n%s", err, out.String())
	}
	return out.String()
}

// tunnel opens one through hopd's TLS and fetches through it, by name.
func (e *tlsEnv) tunnel(t *testing.T, name string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ready := make(chan struct{})
	errs := make(chan error, 1)
	o := client.TunnelOptions{
		Server: "https://" + e.cfg.PublicHost, Connect: e.addr, CAFile: e.caFile, Token: e.token,
		Name: name, Local: backend(t), Expires: time.Now().Add(time.Hour),
	}
	go func() { errs <- client.RunTunnel(ctx, o, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-errs:
		t.Fatalf("tunnel over TLS: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("tunnel over TLS didn't start")
	}
	host := name + "." + e.cfg.TunnelDomain
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: e.roots},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", e.addr)
		},
	}}
	res, err := c.Get("https://" + host + "/tls")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(b) != "hello from /tls" {
		t.Fatalf("through the tunnel over TLS: %d %q", res.StatusCode, b)
	}
}

func (e *tlsEnv) addAgent(t *testing.T) {
	t.Helper()
	var err error
	e.token, err = e.run.Store.AddAgent(context.Background(), "tester", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
}

// Mode B: names flat under the zone (s.example.test, demo.example.test), one
// certificate from files, as with Cloudflare's Origin CA behind its proxy.
func TestFileCertsFlatNames(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey := newCA(t)
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeLeaf(t, caCert, caKey, []string{"*.example.test", "example.test"}, cert, key)
	e := &tlsEnv{cfg: testConfig(), roots: x509.NewCertPool()}
	e.roots.AddCert(caCert)
	e.caFile = filepath.Join(dir, "ca.pem")
	os.WriteFile(e.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}), 0o644)
	e.cfg.PublicHost, e.cfg.TunnelDomain = "s.example.test", "example.test"

	certs := &hopd.FileCerts{Cert: cert, Key: key}
	e.run = run(t, hopd.Options{Server: e.cfg, HTTPS: "127.0.0.1:0", Certs: certs})
	e.addr = e.run.HTTPS
	e.addAgent(t)
	out := e.check(t)
	if !strings.Contains(out, "frpc's websocket gets through") {
		t.Fatalf("check said:\n%s", out)
	}
	e.tunnel(t, "demo")

	// s is the public host's own name: no tunnel may take it.
	o := client.TunnelOptions{Server: "https://s.example.test", Connect: e.addr, CAFile: e.caFile,
		Token: e.token, Name: "s", Local: "127.0.0.1:1", Expires: time.Now().Add(time.Hour)}
	if err := client.RunTunnel(context.Background(), o, nil); err == nil {
		t.Fatal("a tunnel took the public host's name")
	}
}

// A certificate that doesn't cover the tunnel names fails the check.
func TestCheckCatchesWrongCert(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey := newCA(t)
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeLeaf(t, caCert, caKey, []string{"s.test"}, cert, key) // no *.t.test
	e := &tlsEnv{cfg: testConfig(), roots: x509.NewCertPool()}
	e.roots.AddCert(caCert)
	e.run = run(t, hopd.Options{Server: e.cfg, HTTPS: "127.0.0.1:0", Certs: &hopd.FileCerts{Cert: cert, Key: key}})
	var out bytes.Buffer
	err := hopd.Check(context.Background(), hopd.CheckOptions{
		PublicHost: "s.test", TunnelDomain: "t.test", Scheme: "https",
		Connect: e.run.HTTPS, RootCAs: e.roots, Out: &out,
	})
	if err == nil || !strings.Contains(out.String(), "FAIL  TLS hop-check-") {
		t.Fatalf("check passed a certificate without the wildcard: %v\n%s", err, out.String())
	}
}

// A proxy that doesn't send hopd the tunnel names fails the check.
func TestCheckCatchesProxyNotForwarding(t *testing.T) {
	r := run(t, hopd.Options{Server: testConfig(), HTTP: "127.0.0.1:0"})
	hopURL := "http://" + r.HTTP
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(strings.Split(req.Host, ":")[0], ".t.test") {
			http.Error(w, "default site", http.StatusNotFound)
			return
		}
		res, err := http.Get(hopURL + req.URL.RequestURI())
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		defer res.Body.Close()
		for k, v := range res.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(res.StatusCode)
		io.Copy(w, res.Body)
	}))
	defer proxy.Close()
	var out bytes.Buffer
	err := hopd.Check(context.Background(), hopd.CheckOptions{
		PublicHost: "s.test", TunnelDomain: "t.test", Scheme: "http",
		Connect: strings.TrimPrefix(proxy.URL, "http://"), Out: &out,
	})
	o := out.String()
	if err == nil || !strings.Contains(o, "ok    hopd answers") || !strings.Contains(o, "FAIL  tunnel names reach hopd") ||
		!strings.Contains(o, "FAIL  frpc's websocket") {
		t.Fatalf("check missed what the proxy gets wrong: %v\n%s", err, o)
	}
}

// Mode A: a Let's Encrypt-style CA (Pebble), DNS-01 through a DNS provider,
// a certificate for the public host and one for the tunnel wildcard, and
// both exported for a proxy.
func TestACMECerts(t *testing.T) {
	t.Setenv("PEBBLE_VA_NOSLEEP", "1")
	t.Setenv("PEBBLE_WFE_NONCEREJECT", "0")
	zone := newZone(t, "acme.test.")

	logger := log.New(io.Discard, "", 0)
	store := db.NewMemoryStore()
	authority := ca.New(logger, store, "", "ecdsa", 0, 1, map[string]ca.Profile{"default": {}})
	validator := va.New(logger, 0, 0, false, zone.addr, store)
	front := wfe.New(logger, store, validator, authority, []string{"pebble.letsencrypt.org"}, false, false, 3, 5)
	acmeSrv := httptest.NewTLSServer(front.Handler())
	defer acmeSrv.Close()
	acmeRoots := x509.NewCertPool()
	acmeRoots.AddCert(acmeSrv.Certificate())

	e := &tlsEnv{cfg: testConfig(), roots: x509.NewCertPool()}
	e.cfg.PublicHost, e.cfg.TunnelDomain = "s.acme.test", "t.acme.test"
	export := t.TempDir()
	certs := &hopd.ACMECerts{
		Names: hopd.Names(e.cfg.PublicHost, e.cfg.TunnelDomain), Email: "",
		CA: acmeSrv.URL + "/dir", Storage: t.TempDir(), DNS: zone, Export: export,
		TrustedRoots: acmeRoots, Resolvers: []string{zone.addr}, PropagationDelay: 10 * time.Millisecond,
	}
	e.run = run(t, hopd.Options{Server: e.cfg, HTTPS: "127.0.0.1:0", Certs: certs})
	e.addr = e.run.HTTPS
	root := authority.GetRootCert(0)
	rootCert, err := x509.ParseCertificate(root.DER)
	if err != nil {
		t.Fatal(err)
	}
	e.roots.AddCert(rootCert)
	e.caFile = filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(e.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.DER}), 0o644)
	e.addAgent(t)
	e.check(t)
	e.tunnel(t, "demo")

	for _, d := range []string{"s.acme.test", "wildcard.t.acme.test"} {
		for _, f := range []string{"fullchain.pem", "privkey.pem"} {
			if _, err := os.Stat(filepath.Join(export, d, f)); err != nil {
				t.Errorf("export: %v", err)
			}
		}
	}
	if zone.left() != 0 {
		t.Errorf("challenge records left behind: %d", zone.left())
	}
}

// zone is a DNS server for one zone that's also its libdns provider, as
// Cloudflare is both for a real one.
type zone struct {
	name string
	addr string
	mu   sync.Mutex
	txt  map[string][]string
}

func newZone(t *testing.T, name string) *zone {
	// One port for UDP and TCP (Pebble asks over TCP). The kernel picks a
	// free UDP port; its TCP twin may be another test's, so try again then.
	var (
		pc  net.PacketConn
		l   net.Listener
		err error
	)
	for range 20 {
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if l, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	z := &zone{name: name, addr: pc.LocalAddr().String(), txt: map[string][]string{}}
	for _, srv := range []*dns.Server{{PacketConn: pc, Handler: z}, {Listener: l, Handler: z}} {
		go srv.ActivateAndServe()
		t.Cleanup(func() { srv.Shutdown() })
	}
	return z
}

func (z *zone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	soa := &dns.SOA{Hdr: dns.RR_Header{Name: z.name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns: "ns." + z.name, Mbox: "hostmaster." + z.name, Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minttl: 60}
	for _, q := range r.Question {
		name := strings.ToLower(q.Name)
		switch {
		case q.Qtype == dns.TypeSOA && name == z.name:
			m.Answer = append(m.Answer, soa)
		case q.Qtype == dns.TypeTXT:
			z.mu.Lock()
			for _, v := range z.txt[name] {
				m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 1}, Txt: []string{v}})
			}
			z.mu.Unlock()
		}
		if len(m.Answer) == 0 && strings.HasSuffix(name, z.name) {
			m.Ns = append(m.Ns, soa)
		}
	}
	w.WriteMsg(m)
}

func (z *zone) AppendRecords(ctx context.Context, zoneName string, recs []libdns.Record) ([]libdns.Record, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	for _, rec := range recs {
		rr := rec.RR()
		name := dns.Fqdn(strings.ToLower(libdns.AbsoluteName(rr.Name, zoneName)))
		z.txt[name] = append(z.txt[name], rr.Data)
	}
	return recs, nil
}

func (z *zone) DeleteRecords(ctx context.Context, zoneName string, recs []libdns.Record) ([]libdns.Record, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	for _, rec := range recs {
		rr := rec.RR()
		name := dns.Fqdn(strings.ToLower(libdns.AbsoluteName(rr.Name, zoneName)))
		var keep []string
		for _, v := range z.txt[name] {
			if v != rr.Data {
				keep = append(keep, v)
			}
		}
		if len(keep) == 0 {
			delete(z.txt, name)
		} else {
			z.txt[name] = keep
		}
	}
	return recs, nil
}

func (z *zone) left() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return len(z.txt)
}

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "hop test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

func writeLeaf(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, names []string, certFile, keyFile string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
}
