// Package client talks to hopd: its API, and frps for tunnels.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/aronnaxlin/hop/internal/server"
)

type API struct {
	Base  string // https://s.example.com
	Token string
	HTTP  *http.Client
}

func (a *API) do(ctx context.Context, method, path string, in, out any) error {
	var body bytes.Buffer
	if in != nil {
		if err := json.NewEncoder(&body).Encode(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, a.Base+path, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := a.HTTP
	if c == nil {
		c = &http.Client{Timeout: 20 * time.Second}
	}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		json.NewDecoder(res.Body).Decode(&e)
		if e.Error == "" {
			e.Error = res.Status
		}
		return fmt.Errorf("%s", e.Error)
	}
	if out != nil {
		return json.NewDecoder(res.Body).Decode(out)
	}
	return nil
}

type WhoAmI struct {
	Agent        string `json:"agent"`
	Admin        bool   `json:"admin"`
	PublicHost   string `json:"public_host"`
	TunnelDomain string `json:"tunnel_domain"`
	LinkBase     string `json:"link_base"`
	DefaultTTL   string `json:"default_ttl"`
	MaxTTL       string `json:"max_ttl"`
}

func (a *API) WhoAmI(ctx context.Context) (WhoAmI, error) {
	var w WhoAmI
	return w, a.do(ctx, http.MethodGet, "/api/whoami", nil, &w)
}

func (a *API) AddLink(ctx context.Context, req server.LinkRequest) (server.LinkResponse, error) {
	var out server.LinkResponse
	return out, a.do(ctx, http.MethodPost, "/api/links", req, &out)
}

func all(everyone bool) string {
	if everyone {
		return "?all=1"
	}
	return ""
}

func (a *API) Links(ctx context.Context, everyone bool) ([]server.LinkResponse, error) {
	var out []server.LinkResponse
	return out, a.do(ctx, http.MethodGet, "/api/links"+all(everyone), nil, &out)
}

func (a *API) RemoveLink(ctx context.Context, code string) error {
	return a.do(ctx, http.MethodDelete, "/api/links/"+url.PathEscape(code), nil, nil)
}

func (a *API) Tunnels(ctx context.Context, everyone bool) ([]server.TunnelResponse, error) {
	var out []server.TunnelResponse
	return out, a.do(ctx, http.MethodGet, "/api/tunnels"+all(everyone), nil, &out)
}

func (a *API) KillTunnel(ctx context.Context, name string) error {
	return a.do(ctx, http.MethodDelete, "/api/tunnels/"+url.PathEscape(name), nil, nil)
}
