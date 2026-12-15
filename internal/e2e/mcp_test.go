package e2e

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aronnaxlin/hop/internal/client"
	"github.com/aronnaxlin/hop/internal/hopmcp"
)

// An agent opens a tunnel over MCP; it serves, behind auth, and closes when
// the agent's session ends.
func TestMCP(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	s := hopmcp.New(client.Hop{Server: e.public, Token: e.token})
	if err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
	st, ct := mcp.NewInMemoryTransports()
	ended := make(chan error, 1)
	go func() { ended <- s.Run(ctx, st) }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "agent"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := func(name string, args map[string]any, out any) *mcp.CallToolResult {
		t.Helper()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		if out != nil && !res.IsError {
			b, _ := json.Marshal(res.StructuredContent)
			json.Unmarshal(b, out)
		}
		return res
	}

	var tun client.Tunnel
	if res := call("open_tunnel", map[string]any{"port": e.backend, "name": "agentic", "ttl": "10m"}, &tun); res.IsError {
		t.Fatalf("open_tunnel: %+v", res.Content[0])
	}
	if tun.URL != "https://agentic.t.test" || tun.Password == "" {
		t.Fatalf("opened: %+v", tun)
	}
	if code, _ := e.get(t, "agentic", "/"); code != 401 {
		t.Fatalf("without auth: %d", code)
	}
	if code, body := e.get(t, "agentic", "/m", tun.User, tun.Password); code != 200 || body != "hello from /m" {
		t.Fatalf("through it: %d %q", code, body)
	}
	if res := call("open_tunnel", map[string]any{"port": e.backend, "name": "www"}, nil); !res.IsError {
		t.Fatal("opened a reserved name")
	}
	var link struct{ Short string }
	if res := call("shorten", map[string]any{"url": "https://example.com"}, &link); res.IsError || link.Short == "" {
		t.Fatalf("shorten: %+v", res)
	}

	cs.Close() // the agent goes
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("server still running after the client left")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, _ := e.get(t, "agentic", "/", tun.User, tun.Password)
		if code != 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("tunnel outlived the session")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestMCPRefusesAdminToken(t *testing.T) {
	e := start(t)
	token, err := e.st.AddAgent(context.Background(), "boss", true, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := hopmcp.New(client.Hop{Server: e.public, Token: token}).Check(context.Background()); err == nil {
		t.Fatal("took an admin token")
	}
	if err := hopmcp.New(client.Hop{Server: e.public, Token: "hop_wrong"}).Check(context.Background()); err == nil {
		t.Fatal("took an unknown token")
	}
}
