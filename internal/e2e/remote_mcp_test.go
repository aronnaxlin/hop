package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aronnaxlin/hop/internal/server"
)

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

// connect adds hopd's /mcp by URL and token, as a client with nothing installed would.
func (e *env) connect(t *testing.T, token string) (*mcp.ClientSession, error) {
	t.Helper()
	tr := &mcp.StreamableClientTransport{Endpoint: e.public + "/mcp", HTTPClient: &http.Client{Transport: bearer{token}}}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "remote-agent"}, nil).Connect(context.Background(), tr, nil)
	if err == nil {
		t.Cleanup(func() { cs.Close() })
	}
	return cs, err
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any, out any) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	if out != nil && !res.IsError {
		b, _ := json.Marshal(res.StructuredContent)
		json.Unmarshal(b, out)
	}
	return res
}

// An agent with only hopd's URL and its token makes links, and sees and
// closes the tunnels it opened elsewhere; it can't open one from here.
func TestRemoteMCP(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	cs, err := e.connect(t, e.token)
	if err != nil {
		t.Fatal(err)
	}

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	slices.Sort(names)
	if want := []string{"close_tunnel", "delete_link", "list_links", "list_tunnels", "shorten"}; !slices.Equal(names, want) {
		t.Fatalf("tools: %v, want %v", names, want)
	}

	var link server.LinkResponse
	if res := call(t, cs, "shorten", map[string]any{"url": "https://example.com/r", "code": "via-mcp"}, &link); res.IsError {
		t.Fatalf("shorten: %+v", res.Content[0])
	}
	if !strings.HasSuffix(link.Short, "/via-mcp") || link.Owner != "tester" {
		t.Fatalf("link: %+v", link)
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := noRedirect.Get(e.public + "/via-mcp")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "https://example.com/r" {
		t.Fatalf("redirect: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if res := call(t, cs, "shorten", map[string]any{"url": "https://example.com", "code": "mcp"}, nil); !res.IsError {
		t.Fatal("took the code mcp, which would hide the endpoint")
	}
	if res := call(t, cs, "shorten", map[string]any{"url": "javascript:alert(1)"}, nil); !res.IsError {
		t.Fatal("shortened a non-http URL")
	}
	var links struct{ Links []server.LinkResponse }
	if call(t, cs, "list_links", nil, &links); len(links.Links) != 1 {
		t.Fatalf("links: %+v", links)
	}

	// Another agent's things are out of reach.
	other, err := e.st.AddAgent(ctx, "other", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ocs, err := e.connect(t, other)
	if err != nil {
		t.Fatal(err)
	}
	if res := call(t, ocs, "delete_link", map[string]any{"code": "via-mcp"}, nil); !res.IsError {
		t.Fatal("deleted another agent's link")
	}

	// A tunnel opened with the CLI on the dev machine; closed from here.
	e.open(t, e.options("remote"))
	var ts struct{ Tunnels []server.TunnelResponse }
	if call(t, cs, "list_tunnels", nil, &ts); len(ts.Tunnels) != 1 || ts.Tunnels[0].Name != "remote" {
		t.Fatalf("tunnels: %+v", ts)
	}
	if res := call(t, ocs, "close_tunnel", map[string]any{"name": "remote"}, nil); !res.IsError {
		t.Fatal("closed another agent's tunnel")
	}
	if res := call(t, cs, "close_tunnel", map[string]any{"name": "remote"}, nil); res.IsError {
		t.Fatalf("close_tunnel: %+v", res.Content[0])
	}
	if code, _ := e.get(t, "remote", "/"); code != http.StatusNotFound {
		t.Fatalf("after close_tunnel: %d", code)
	}

	if res := call(t, cs, "delete_link", map[string]any{"code": "via-mcp"}, nil); res.IsError {
		t.Fatalf("delete_link: %+v", res.Content[0])
	}
}

func TestRemoteMCPAuth(t *testing.T) {
	e := start(t)
	admin, err := e.st.AddAgent(context.Background(), "boss", true, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		token string
		want  int
	}{{"", 401}, {"hop_wrong", 401}, {admin, 403}} {
		req, _ := http.NewRequest(http.MethodPost, e.public+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != c.want {
			t.Errorf("token %q: %d, want %d", c.token, res.StatusCode, c.want)
		}
	}
	if _, err := e.connect(t, admin); err == nil {
		t.Fatal("connected with an admin token")
	}
}
