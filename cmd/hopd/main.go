// hopd is hop's server, all in one process: tunnels (frps, embedded), short
// links, the API and the panel. It's configured by environment variables;
// see the README.
//
//	hopd [serve]                              run
//	hopd check [--http] [--connect HOST:PORT] look at the running server from outside
//	hopd agent add NAME [--admin]             register an agent; prints its token once
//	hopd agent ls | rm NAME
//	hopd tunnel ls                            live tunnels, everyone's
//	hopd tunnel kill NAME                     end a tunnel now
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/aronnaxlin/hop/internal/client"
	"github.com/aronnaxlin/hop/internal/hopd"
	"github.com/aronnaxlin/hop/internal/server"
	"github.com/aronnaxlin/hop/internal/store"
)

var version = "dev"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func duration(k, def string) (time.Duration, error) {
	d, err := time.ParseDuration(env(k, def))
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration, like 2h", k)
	}
	return d, nil
}

func main() {
	server.Version = version
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"serve"}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, args); err != nil {
		fmt.Fprintln(os.Stderr, "hopd:", err)
		os.Exit(1)
	}
}

func dataDir() string { return env("HOPD_DATA", "data") }
func dbPath() string  { return filepath.Join(dataDir(), "hop.db") }

func run(ctx context.Context, args []string) error {
	switch args[0] {
	case "serve":
		return serve(ctx)
	case "check":
		return check(ctx, args[1:])
	case "version":
		fmt.Println(version)
		return nil
	}
	if err := os.MkdirAll(dataDir(), 0o700); err != nil {
		return err
	}
	st, err := store.Open(dbPath())
	if err != nil {
		return err
	}
	defer st.Close()
	now := time.Now()
	switch strings.Join(args[:min(2, len(args))], " ") {
	case "agent add":
		admin := len(args) == 4 && args[3] == "--admin"
		if len(args) != 3 && !admin || !server.ValidName(args[2]) {
			return errors.New("usage: hopd agent add NAME [--admin] (lowercase letters, digits and -)")
		}
		token, err := st.AddAgent(ctx, args[2], admin, now)
		if err != nil {
			return err
		}
		fmt.Println(token)
		return nil
	case "agent ls":
		agents, err := st.Agents(ctx)
		if err != nil {
			return err
		}
		for _, a := range agents {
			role := "agent"
			if a.Admin {
				role = "admin"
			}
			fmt.Printf("%s\t%s\t%s\n", a.Name, role, a.Created.Format(time.DateTime))
		}
		return nil
	case "agent rm":
		if len(args) != 3 {
			return errors.New("usage: hopd agent rm NAME")
		}
		return st.RemoveAgent(ctx, args[2])
	case "tunnel ls":
		ts, err := st.Tunnels(ctx, "", now)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tOWNER\tLOCAL\tPROTECTED\tEXPIRES")
		for _, t := range ts {
			fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\n", t.Name, t.Owner, t.Local, t.Protected, t.Expires.Format(time.DateTime))
		}
		return w.Flush()
	case "tunnel kill":
		if len(args) != 3 {
			return errors.New("usage: hopd tunnel kill NAME")
		}
		return st.Expire(ctx, args[2], "", now)
	}
	return fmt.Errorf("unknown command %q", strings.Join(args, " "))
}

func names() (publicHost, tunnelDomain string, err error) {
	publicHost = strings.ToLower(os.Getenv("HOPD_PUBLIC_HOST"))
	tunnelDomain = strings.ToLower(os.Getenv("HOPD_TUNNEL_DOMAIN"))
	if publicHost == "" || tunnelDomain == "" {
		return "", "", errors.New("set HOPD_PUBLIC_HOST (like s.example.com) and HOPD_TUNNEL_DOMAIN (like t.example.com)")
	}
	return publicHost, tunnelDomain, nil
}

func serve(ctx context.Context) error {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	client.SetLog(os.Stderr) // frps's warnings
	publicHost, tunnelDomain, err := names()
	if err != nil {
		return err
	}
	cfg := server.Config{TunnelDomain: tunnelDomain, PublicHost: publicHost,
		LinkBase: strings.TrimRight(os.Getenv("HOPD_LINK_BASE"), "/")}
	if cfg.DefaultTTL, err = duration("HOPD_DEFAULT_TTL", "2h"); err != nil {
		return err
	}
	if cfg.MaxTTL, err = duration("HOPD_MAX_TTL", "168h"); err != nil {
		return err
	}
	if cfg.LinkTTL, err = duration("HOPD_LINK_TTL", "168h"); err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir(), 0o700); err != nil {
		return err
	}

	o := hopd.Options{DB: dbPath(), Server: cfg, Log: log, HTTPS: os.Getenv("HOPD_HTTPS")}
	o.HTTP = env("HOPD_HTTP", ":8000")
	if o.HTTPS != "" {
		o.HTTP = env("HOPD_HTTP", ":80")
	}
	if o.HTTP == "off" {
		o.HTTP = ""
	}

	switch mode := os.Getenv("HOPD_CERTS"); mode {
	case "":
		if o.HTTPS != "" {
			return errors.New("HOPD_HTTPS needs HOPD_CERTS: acme or files")
		}
	case "files":
		if os.Getenv("HOPD_CERT_FILE") == "" || os.Getenv("HOPD_KEY_FILE") == "" {
			return errors.New("HOPD_CERTS=files needs HOPD_CERT_FILE and HOPD_KEY_FILE")
		}
		o.Certs = &hopd.FileCerts{Cert: os.Getenv("HOPD_CERT_FILE"), Key: os.Getenv("HOPD_KEY_FILE")}
	case "acme":
		dns, err := hopd.DNSProvider(os.Getenv("HOPD_DNS_PROVIDER"), os.Getenv)
		if err != nil {
			return err
		}
		o.Certs = &hopd.ACMECerts{
			Names: hopd.Names(publicHost, tunnelDomain), Email: os.Getenv("HOPD_ACME_EMAIL"),
			CA: os.Getenv("HOPD_ACME_CA"), Storage: filepath.Join(dataDir(), "acme"), DNS: dns,
			Export: os.Getenv("HOPD_CERT_EXPORT"), Log: log,
		}
	default:
		return fmt.Errorf("HOPD_CERTS is %q: want acme, files or nothing", mode)
	}
	return hopd.Run(ctx, o)
}

func check(ctx context.Context, args []string) error {
	publicHost, tunnelDomain, err := names()
	if err != nil {
		return err
	}
	o := hopd.CheckOptions{PublicHost: publicHost, TunnelDomain: tunnelDomain, Scheme: "https", Out: os.Stdout}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--http":
			o.Scheme = "http"
		case "--connect":
			if i+1 == len(args) {
				return errors.New("--connect needs HOST:PORT")
			}
			i++
			o.Connect = args[i]
		default:
			return errors.New("usage: hopd check [--http] [--connect HOST:PORT]")
		}
	}
	return hopd.Check(ctx, o)
}
