// hop exposes a local port as https://NAME.<tunnel domain> for a while, and
// makes short links, on a hopd server. Agents use it; see `hop help`.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aronnaxlin/hop/internal/client"
	"github.com/aronnaxlin/hop/internal/hopmcp"
	"github.com/aronnaxlin/hop/internal/server"
)

var version = "dev"

const usage = `hop: quick tunnels and short links on your own server

  hop http PORT|HOST:PORT [--name NAME] [--ttl 2h] [--public] [--json]
      Serve a local port at https://NAME.<tunnel domain> until the ttl is up or
      you stop it (Ctrl-C). It's behind basic auth (user "hop", a random
      password, both printed) unless --public. Runs in the foreground.
  hop ls [--all]                 your live tunnels (--all: everyone's, admins only)
  hop kill NAME                  end a tunnel now

  hop link URL [--code CODE] [--ttl 168h|never] [--max N] [--json]
  hop links [--all]
  hop unlink CODE

  hop mcp                        run as an MCP server over stdio, for an agent
  hop login SERVER TOKEN         save them to ` + "`~/.config/hop/config.json`" + `
  hop whoami

SERVER is hopd's address, like https://s.example.com. HOP_SERVER and HOP_TOKEN
override the config file: give each agent its own token that way.
`

type Config struct {
	Server string `json:"server"`
	Token  string `json:"token"`
}

func configPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = filepath.Join(os.Getenv("HOME"), ".config")
	}
	return filepath.Join(dir, "hop", "config.json")
}

func loadConfig() Config {
	var c Config
	if b, err := os.ReadFile(configPath()); err == nil {
		json.Unmarshal(b, &c)
	}
	if v := os.Getenv("HOP_SERVER"); v != "" {
		c.Server = v
	}
	if v := os.Getenv("HOP_TOKEN"); v != "" {
		c.Token = v
	}
	c.Server = strings.TrimRight(c.Server, "/")
	return c
}

func (c Config) hop() (client.Hop, error) {
	if c.Server == "" || c.Token == "" {
		return client.Hop{}, errors.New("no server or token: run `hop login SERVER TOKEN`, or set HOP_SERVER and HOP_TOKEN")
	}
	return client.Hop{Server: c.Server, Token: c.Token}, nil
}

func (c Config) api() (*client.API, error) {
	h, err := c.hop()
	if err != nil {
		return nil, err
	}
	return h.API(), nil
}

// parse takes flags wherever they are among the arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func main() {
	if len(os.Args) < 2 || os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help" {
		fmt.Print(usage)
		return
	}
	server.Version = version
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if os.Args[1] == "mcp" {
		client.SetLog(nil) // stdout is the protocol; frp's warnings would garble it
	} else {
		client.SetLog(os.Stderr)
	}
	err := run(ctx, os.Args[1], os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "hop:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cmd string, args []string) error {
	cfg := loadConfig()
	fs := flag.NewFlagSet("hop "+cmd, flag.ContinueOnError)
	switch cmd {
	case "http":
		name := fs.String("name", "", "subdomain (default: random)")
		ttl := fs.Duration("ttl", 0, "how long it lives (default: the server's)")
		public := fs.Bool("public", false, "no basic auth")
		asJSON := fs.Bool("json", false, "print one JSON line")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: hop http PORT|HOST:PORT")
		}
		return tunnel(ctx, cfg, pos[0], *name, *ttl, *public, *asJSON)

	case "ls", "links":
		everyone := fs.Bool("all", false, "everyone's")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		api, err := cfg.api()
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		if cmd == "ls" {
			ts, err := api.Tunnels(ctx, *everyone)
			if err != nil {
				return err
			}
			fmt.Fprintln(w, "URL\tOWNER\tLOCAL\tAUTH\tEXPIRES")
			for _, t := range ts {
				fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\n", t.URL, t.Owner, t.Local, t.Protected, t.Expires.Local().Format(time.DateTime))
			}
		} else {
			ls, err := api.Links(ctx, *everyone)
			if err != nil {
				return err
			}
			fmt.Fprintln(w, "SHORT\tURL\tOWNER\tVISITS\tEXPIRES")
			for _, l := range ls {
				exp := "never"
				if !l.Expires.IsZero() {
					exp = l.Expires.Local().Format(time.DateTime)
				}
				visits := strconv.Itoa(l.Visits)
				if l.MaxVisits > 0 {
					visits += "/" + strconv.Itoa(l.MaxVisits)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", l.Short, l.URL, l.Owner, visits, exp)
			}
		}
		return w.Flush()

	case "kill", "unlink":
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return fmt.Errorf("usage: hop %s NAME", cmd)
		}
		api, err := cfg.api()
		if err != nil {
			return err
		}
		if cmd == "kill" {
			return api.KillTunnel(ctx, pos[0])
		}
		return api.RemoveLink(ctx, pos[0])

	case "link":
		code := fs.String("code", "", "the short code (default: random)")
		ttl := fs.String("ttl", "", `how long it lives, or "never" (default: the server's)`)
		maxVisits := fs.Int("max", 0, "stop working after this many visits")
		asJSON := fs.Bool("json", false, "print JSON")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: hop link URL")
		}
		api, err := cfg.api()
		if err != nil {
			return err
		}
		l, err := api.AddLink(ctx, server.LinkRequest{URL: pos[0], Code: *code, TTL: *ttl, MaxVisits: *maxVisits})
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(l)
		}
		fmt.Println(l.Short)
		return nil

	case "login":
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: hop login SERVER TOKEN (SERVER like https://s.example.com)")
		}
		cfg = Config{Server: strings.TrimRight(pos[0], "/"), Token: pos[1]}
		if !strings.Contains(cfg.Server, "://") {
			cfg.Server = "https://" + cfg.Server
		}
		api, _ := cfg.api()
		who, err := api.WhoAmI(ctx)
		if err != nil {
			return fmt.Errorf("checking the token: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(configPath()), 0o700); err != nil {
			return err
		}
		b, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(configPath(), append(b, '\n'), 0o600); err != nil {
			return err
		}
		fmt.Printf("logged in as %s (%s)\n", who.Agent, configPath())
		return nil

	case "mcp":
		h, err := cfg.hop()
		if err != nil {
			return err
		}
		s := hopmcp.New(h)
		if err := s.Check(ctx); err != nil {
			return err
		}
		return s.Run(ctx, &mcp.StdioTransport{})

	case "version":
		fmt.Println(version)
		return nil

	case "whoami":
		api, err := cfg.api()
		if err != nil {
			return err
		}
		who, err := api.WhoAmI(ctx)
		if err != nil {
			return err
		}
		role := "agent"
		if who.Admin {
			role = "admin"
		}
		fmt.Printf("%s (%s) on %s\ntunnels: https://NAME.%s, %s by default, at most %s\nlinks:   %s/CODE\n",
			who.Agent, role, cfg.Server, who.TunnelDomain, who.DefaultTTL, who.MaxTTL, who.LinkBase)
		return nil
	}
	return fmt.Errorf("unknown command %q (see `hop help`)", cmd)
}

func tunnel(ctx context.Context, cfg Config, target, name string, ttl time.Duration, public, asJSON bool) error {
	h, err := cfg.hop()
	if err != nil {
		return err
	}
	if ttl < 0 {
		return errors.New("--ttl must be positive")
	}
	t, done, err := h.Open(ctx, client.Request{Local: target, Name: name, TTL: ttl, Public: public})
	if err != nil {
		return err
	}
	if asJSON {
		json.NewEncoder(os.Stdout).Encode(t)
	} else {
		fmt.Printf("%s  ->  %s\n", t.URL, t.Local)
		if t.User != "" {
			fmt.Printf("basic auth: %s / %s\n", t.User, t.Password)
		}
		fmt.Printf("expires %s (stop with Ctrl-C or `hop kill %s`)\n", t.Expires.Local().Format(time.DateTime), t.Name)
	}
	err = <-done
	switch {
	case errors.Is(err, client.ErrExpired):
		fmt.Fprintln(os.Stderr, "hop: tunnel expired")
		return nil
	case errors.Is(err, context.Canceled):
		return nil
	}
	return err
}
