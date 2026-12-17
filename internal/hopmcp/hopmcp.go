// Package hopmcp is hop as an MCP server, two ways:
//
//   - New: `hop mcp`, which an agent runs over stdio on its own machine, with
//     its own token. It has every tool; tunnels it opens live as long as its
//     session, and close with it.
//   - Remote: hopd's own endpoint at PublicHost/mcp, which an agent adds by URL
//     and token, with nothing to install. It can't open tunnels: a tunnel
//     needs a process on the machine whose localhost it serves, which hopd
//     isn't. It has short links, and lists and closes tunnels opened elsewhere.
package hopmcp

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aronnaxlin/hop/internal/client"
	"github.com/aronnaxlin/hop/internal/server"
)

const instructions = `hop gives this agent public HTTPS URLs for local ports (tunnels) and short links, on the user's own server.

Tunnels are for showing the user (or another service) something running here: a dev server, a preview, a webhook receiver. They are behind basic auth unless you ask for public, they expire (the server's default unless you give ttl), and all of them close when this session ends. Give the user the URL and, if it has one, the user and password. Close a tunnel as soon as it's no longer needed.

Short links redirect to any http(s) URL; they expire too.`

// API is what the tools use of hopd, as one agent: *client.API over HTTP, or
// *server.Agent inside hopd.
type API interface {
	AddLink(ctx context.Context, req server.LinkRequest) (server.LinkResponse, error)
	Links(ctx context.Context, everyone bool) ([]server.LinkResponse, error)
	RemoveLink(ctx context.Context, code string) error
	Tunnels(ctx context.Context, everyone bool) ([]server.TunnelResponse, error)
	KillTunnel(ctx context.Context, name string) error
}

var (
	_ API = (*client.API)(nil)
	_ API = (*server.Agent)(nil)
)

// Server is hop's MCP server for one agent.
type Server struct {
	hop client.Hop

	mu      sync.Mutex
	tunnels map[string]*open
}

type open struct {
	t     client.Tunnel
	close context.CancelFunc
}

// New makes one; it doesn't contact the server yet.
func New(hop client.Hop) *Server { return &Server{hop: hop, tunnels: map[string]*open{}} }

// Check refuses tokens an agent shouldn't hold: unknown ones, and admins'.
func (s *Server) Check(ctx context.Context) error {
	who, err := s.hop.API().WhoAmI(ctx)
	if err != nil {
		return fmt.Errorf("checking the token: %w", err)
	}
	if who.Admin {
		return errors.New("this is an admin token: give the agent its own with `hopd agent add NAME`, or create one in the panel")
	}
	return nil
}

// Run serves over t until the client goes, then closes every tunnel.
func (s *Server) Run(ctx context.Context, t mcp.Transport) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	srv := mcp.NewServer(&mcp.Implementation{Name: "hop", Version: server.Version}, &mcp.ServerOptions{Instructions: instructions})
	s.register(ctx, srv)
	err := srv.Run(ctx, t)
	s.closeAll()
	return err
}

type OpenIn struct {
	Port   string `json:"port" jsonschema:"the local port, or host:port, to serve"`
	Name   string `json:"name,omitempty" jsonschema:"the subdomain: lowercase letters, digits and -; random if left out"`
	TTL    string `json:"ttl,omitempty" jsonschema:"how long it lives, like 30m or 2h; the server's default if left out"`
	Public bool   `json:"public,omitempty" jsonschema:"no basic auth: anyone with the URL gets in. Only for things meant to be public"`
}

type NameIn struct {
	Name string `json:"name" jsonschema:"the tunnel's name"`
}

type TunnelsOut struct {
	Tunnels []server.TunnelResponse `json:"tunnels"`
}

type LinkIn struct {
	URL       string `json:"url" jsonschema:"where the link goes: an http or https URL"`
	Code      string `json:"code,omitempty" jsonschema:"the short code; random if left out"`
	TTL       string `json:"ttl,omitempty" jsonschema:"how long it works, like 1h or 168h, or never; the server's default if left out"`
	MaxVisits int    `json:"max_visits,omitempty" jsonschema:"stop working after this many visits"`
}

type CodeIn struct {
	Code string `json:"code" jsonschema:"the short link's code"`
}

type LinksOut struct {
	Links []server.LinkResponse `json:"links"`
}

type Empty struct{}

type OK struct {
	OK bool `json:"ok"`
}

func (s *Server) register(ctx context.Context, srv *mcp.Server) {
	mcp.AddTool(srv, &mcp.Tool{Name: "open_tunnel", Description: "Serve a local port at a public HTTPS URL until it expires, it's closed, or this session ends. Returns the URL and its basic-auth user and password."},
		func(_ context.Context, _ *mcp.CallToolRequest, in OpenIn) (*mcp.CallToolResult, client.Tunnel, error) {
			var ttl time.Duration
			if in.TTL != "" {
				d, err := time.ParseDuration(in.TTL)
				if err != nil || d <= 0 {
					return nil, client.Tunnel{}, fmt.Errorf("bad ttl %q: like 30m or 2h", in.TTL)
				}
				ttl = d
			}
			// The tunnel outlives the call: it's tied to the session.
			tctx, cancel := context.WithCancel(ctx)
			t, done, err := s.hop.Open(tctx, client.Request{Local: in.Port, Name: in.Name, TTL: ttl, Public: in.Public})
			if err != nil {
				cancel()
				return nil, client.Tunnel{}, err
			}
			s.mu.Lock()
			s.tunnels[t.Name] = &open{t: t, close: cancel}
			s.mu.Unlock()
			go func() {
				<-done
				cancel()
				s.mu.Lock()
				if o := s.tunnels[t.Name]; o != nil && o.t == t {
					delete(s.tunnels, t.Name)
				}
				s.mu.Unlock()
			}()
			return nil, t, nil
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "close_tunnel", Description: "End a tunnel now."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in NameIn) (*mcp.CallToolResult, OK, error) {
			s.mu.Lock()
			o := s.tunnels[in.Name]
			delete(s.tunnels, in.Name)
			s.mu.Unlock()
			if o != nil {
				o.close()
			}
			// On the server too: it may be one an earlier session left.
			if err := s.hop.API().KillTunnel(ctx, in.Name); err != nil && o == nil {
				return nil, OK{}, err
			}
			return nil, OK{true}, nil
		})

	registerShared(srv, s.hop.API())
}

// registerShared adds the tools that need nothing on the agent's machine.
func registerShared(srv *mcp.Server, api API) {
	mcp.AddTool(srv, &mcp.Tool{Name: "list_tunnels", Description: "This agent's live tunnels."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ Empty) (*mcp.CallToolResult, TunnelsOut, error) {
			ts, err := api.Tunnels(ctx, false)
			if ts == nil {
				ts = []server.TunnelResponse{}
			}
			return nil, TunnelsOut{ts}, err
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "shorten", Description: "Make a short link to a URL."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in LinkIn) (*mcp.CallToolResult, server.LinkResponse, error) {
			l, err := api.AddLink(ctx, server.LinkRequest{URL: in.URL, Code: in.Code, TTL: in.TTL, MaxVisits: in.MaxVisits})
			return nil, l, err
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "list_links", Description: "This agent's short links."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ Empty) (*mcp.CallToolResult, LinksOut, error) {
			ls, err := api.Links(ctx, false)
			if ls == nil {
				ls = []server.LinkResponse{}
			}
			return nil, LinksOut{ls}, err
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "delete_link", Description: "Remove a short link."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in CodeIn) (*mcp.CallToolResult, OK, error) {
			return nil, OK{true}, api.RemoveLink(ctx, in.Code)
		})
}

// Open lists the tunnels this session holds, by name.
func (s *Server) Open() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for n := range s.tunnels {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func (s *Server) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n, o := range s.tunnels {
		o.close()
		delete(s.tunnels, n)
	}
}
