package hopmcp

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aronnaxlin/hop/internal/server"
)

const remoteInstructions = `hop makes short links on the user's own server, and manages the user's tunnels (public HTTPS URLs for local ports).

This is hop's remote endpoint, on the server itself: it can't open tunnels, since a tunnel has to run on the machine whose port it serves. If the user wants one, tell them to add hop's local MCP server too. It needs Node and nothing else, since npx fetches hop:

  {"command": "npx", "args": ["-y", "@aronnaxlin/hop", "mcp"], "env": {"HOP_SERVER": "<this server's address>", "HOP_TOKEN": "<the same token>"}}

Tunnels opened that way, or with the hop command, show up here, and you can close them.

Short links redirect to any http(s) URL; they expire (the server's default unless you give ttl).`

type agentKey struct{}

// Remote is hop's MCP over streamable HTTP, served by hopd at /mcp. Each
// request carries an agent's token as a bearer token, as the API does; admin
// tokens are refused, as `hop mcp` refuses them. It's stateless: nothing lives
// between requests, so there's no session to hijack or clean up.
func Remote(srv *server.Server) http.Handler {
	h := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		ag, _ := r.Context().Value(agentKey{}).(*server.Agent)
		if ag == nil {
			return nil
		}
		s := mcp.NewServer(&mcp.Implementation{Name: "hop", Version: server.Version}, &mcp.ServerOptions{Instructions: remoteInstructions})
		registerShared(s, ag)
		mcp.AddTool(s, &mcp.Tool{Name: "close_tunnel", Description: "End one of this agent's tunnels now, wherever it was opened."},
			func(ctx context.Context, _ *mcp.CallToolRequest, in NameIn) (*mcp.CallToolResult, OK, error) {
				return nil, OK{true}, ag.KillTunnel(ctx, in.Name)
			})
		return s
	}, &mcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
		// hopd is public and usually behind a proxy on loopback, so requests
		// come from 127.0.0.1 with the public Host. Every request needs a
		// bearer token, never a cookie, so DNS rebinding gains nothing.
		DisableLocalhostProtection: true,
		MaxRequestBodyBytes:        1 << 20,
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, ok := srv.Authenticate(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="hop"`)
			jsonError(w, http.StatusUnauthorized, "unknown token: send an agent's as Authorization: Bearer hop_…")
			return
		}
		if a.Admin {
			jsonError(w, http.StatusForbidden, "this is an admin token: give the agent its own with `hopd agent add NAME`, or create one in the panel")
			return
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), agentKey{}, srv.As(a))))
	})
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
