package hopd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/cloudflare"
	"go.uber.org/zap"
)

// Names are the names one certificate must cover: the public host, and
// every tunnel name. When the public host is itself under the tunnel
// domain, the wildcard covers it.
func Names(publicHost, tunnelDomain string) []string {
	wild := "*." + tunnelDomain
	if covers(wild, publicHost) {
		return []string{wild}
	}
	return []string{publicHost, wild}
}

// covers says whether a certificate name covers host, one wildcard label
// deep, as TLS does.
func covers(name, host string) bool {
	name, host = strings.ToLower(name), strings.ToLower(host)
	if rest, ok := strings.CutPrefix(name, "*."); ok {
		label, parent, ok := strings.Cut(host, ".")
		return ok && label != "" && parent == rest
	}
	return name == host
}

// FileCerts serves a certificate from PEM files, reading them again when
// they change: a Cloudflare Origin CA certificate, or one a tool of your own
// renews.
type FileCerts struct {
	Cert, Key string

	mu      sync.Mutex
	cur     *tls.Certificate
	modTime time.Time
	checked time.Time
}

func (f *FileCerts) Start(ctx context.Context) error {
	_, err := f.load(true)
	return err
}

func (f *FileCerts) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return f.load(false)
}

// load reads the files if they changed, looking at most once a minute.
func (f *FileCerts) load(force bool) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !force && f.cur != nil && time.Since(f.checked) < time.Minute {
		return f.cur, nil
	}
	f.checked = time.Now()
	fi, err := os.Stat(f.Cert)
	if err != nil {
		if f.cur != nil {
			return f.cur, nil
		}
		return nil, err
	}
	if f.cur != nil && fi.ModTime().Equal(f.modTime) {
		return f.cur, nil
	}
	c, err := tls.LoadX509KeyPair(f.Cert, f.Key)
	if err != nil {
		if f.cur != nil {
			return f.cur, nil // mid-replacement: keep the old one
		}
		return nil, err
	}
	f.cur, f.modTime = &c, fi.ModTime()
	return f.cur, nil
}

// Leaf is the certificate being served.
func (f *FileCerts) Leaf() (*x509.Certificate, error) {
	c, err := f.load(true)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(c.Certificate[0])
}

// ACMECerts obtains and renews one certificate for Names over ACME's DNS-01
// challenge, the only one that gives wildcards.
type ACMECerts struct {
	Names   []string
	Email   string
	CA      string // directory URL; Let's Encrypt unless set
	Storage string // directory to keep account and certificates in
	DNS     certmagic.DNSProvider
	// Export, if set, is a directory the certificates are written to
	// whenever obtained or renewed, for a proxy in front of hopd to serve:
	// see writeExport.
	Export string
	Log    *slog.Logger

	// For tests: a CA to trust, DNS servers to look zones up with, and how
	// long to wait for records instead of checking they're there.
	TrustedRoots     *x509.CertPool
	Resolvers        []string
	PropagationDelay time.Duration

	cfg *certmagic.Config
}

func (a *ACMECerts) Start(ctx context.Context) error {
	if len(a.Names) == 0 || a.DNS == nil || a.Storage == "" {
		return errors.New("acme needs names, a DNS provider and a storage directory")
	}
	logger := zap.NewNop()
	if os.Getenv("HOPD_ACME_DEBUG") != "" {
		logger, _ = zap.NewDevelopment()
	}
	var cache *certmagic.Cache
	cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return a.cfg, nil },
		Logger:           logger,
	})
	go func() { <-ctx.Done(); cache.Stop() }()
	a.cfg = certmagic.New(cache, certmagic.Config{
		Storage: &certmagic.FileStorage{Path: a.Storage},
		Logger:  logger,
		OnEvent: func(ctx context.Context, event string, data map[string]any) error {
			if event == "cert_obtained" {
				a.export()
			}
			return nil
		},
	})
	solver := &certmagic.DNS01Solver{DNSManager: certmagic.DNSManager{DNSProvider: a.DNS, Resolvers: a.Resolvers, Logger: logger}}
	if a.PropagationDelay > 0 {
		solver.PropagationDelay, solver.PropagationTimeout = a.PropagationDelay, -1
	}
	ca := a.CA
	if ca == "" {
		ca = certmagic.LetsEncryptProductionCA
	}
	a.cfg.Issuers = []certmagic.Issuer{certmagic.NewACMEIssuer(a.cfg, certmagic.ACMEIssuer{
		CA: ca, Email: a.Email, Agreed: true,
		DisableHTTPChallenge: true, DisableTLSALPNChallenge: true,
		DNS01Solver:  solver,
		TrustedRoots: a.TrustedRoots,
		Logger:       logger,
	})}
	// Obtain now, so a bad token or zone fails at start and not at a
	// visitor's handshake; renewals then run in the background.
	if err := a.cfg.ManageSync(ctx, a.Names); err != nil {
		return err
	}
	a.export()
	return nil
}

func (a *ACMECerts) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return a.cfg.GetCertificate(hello)
}

// export writes the certificate out if it changed.
func (a *ACMECerts) export() {
	if a.Export == "" || a.cfg == nil {
		return
	}
	if err := a.writeExport(); err != nil && a.Log != nil {
		a.Log.Error("export certificate", "dir", a.Export, "err", err)
	}
}

// writeExport writes each name's certificate to its own directory:
// Export/s.example.com/ and Export/wildcard.t.example.com/, each with
// fullchain.pem and privkey.pem. certmagic keeps one certificate per name.
func (a *ACMECerts) writeExport() error {
	ctx := context.Background()
	iss := a.cfg.Issuers[0].(*certmagic.ACMEIssuer)
	for _, n := range a.Names {
		err := a.exportOne(ctx, iss, n, exportDir(a.Export, n))
		// One obtained before the other: the second's own event exports it.
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func exportDir(base, name string) string {
	return filepath.Join(base, strings.ReplaceAll(name, "*", "wildcard"))
}

func (a *ACMECerts) exportOne(ctx context.Context, iss *certmagic.ACMEIssuer, name, dir string) error {
	cert, err := a.cfg.Storage.Load(ctx, certmagic.StorageKeys.SiteCert(iss.IssuerKey(), name))
	if err != nil {
		return err
	}
	key, err := a.cfg.Storage.Load(ctx, certmagic.StorageKeys.SitePrivateKey(iss.IssuerKey(), name))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if old, err := os.ReadFile(filepath.Join(dir, "fullchain.pem")); err == nil && bytes.Equal(old, cert) {
		return nil
	}
	// Key first, then the chain, each by rename: a reader never sees half a
	// file, and a new chain never sits beside an old key for long.
	if err := writeAtomic(filepath.Join(dir, "privkey.pem"), key, 0o600); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, "fullchain.pem"), cert, 0o644); err != nil {
		return err
	}
	if a.Log != nil {
		a.Log.Info("certificate exported", "name", name, "dir", dir)
	}
	return nil
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".hop-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// DNSProvider makes the DNS provider named, from its environment variables.
func DNSProvider(name string, getenv func(string) string) (certmagic.DNSProvider, error) {
	switch name {
	case "cloudflare":
		token := getenv("CLOUDFLARE_API_TOKEN")
		if f := getenv("CLOUDFLARE_API_TOKEN_FILE"); token == "" && f != "" {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			token = strings.TrimSpace(string(b))
		}
		if token == "" {
			return nil, errors.New("cloudflare needs CLOUDFLARE_API_TOKEN or CLOUDFLARE_API_TOKEN_FILE: a token with Zone.DNS edit on the zone")
		}
		return &cloudflare.Provider{APIToken: token}, nil
	case "":
		return nil, errors.New("acme needs a DNS provider (HOPD_DNS_PROVIDER)")
	}
	return nil, fmt.Errorf("unknown DNS provider %q (known: cloudflare)", name)
}
