# hop

Quick tunnels and short links on your own domain, safe by default for AI agents.

![hop demo: a tunnel opens with auth and an expiry, the panel shows its agent and countdown, then a short link](docs/demo.gif)

> **Preview.** hop works and is tested, but it's young: expect rough edges, and changes before 1.0.

> **Notice (2026-12-18): Do not install for now.** The macOS npm packages for `0.1.0-preview.3` were removed and flagged as malware ([GHSA-g292-fpj8-9cxj](https://github.com/advisories/GHSA-g292-fpj8-9cxj), [GHSA-3phj-75fw-f6r8](https://github.com/advisories/GHSA-3phj-75fw-f6r8)), and the maintainer's npm account is currently locked. We believe these are false positives caused by embedding the open-source `frp` client in unsigned binaries (the binaries match the tag byte for byte), and we are currently appealing them ([github/advisory-database#12885](https://github.com/github/advisory-database/issues/12885)). While this is being resolved, we do not recommend installing or running `hop` from any channel.

- `hop http 3000` → `https://k3x9pa.t.example.com`, behind basic auth, gone in 2 hours
- `hop link https://very/long/url` → `https://s.example.com/ab12cd`, gone in 7 days
- an MCP server, so each agent opens tunnels with **its own token**, and they close when its session ends: `npx -y @aronnaxlin/hop mcp`, nothing to install first
- a panel at `https://s.example.com/_/`: live tunnels (visits, close now), links, agents

One server binary (`hopd`, ~15 MB of memory), one client binary (`hop`), one SQLite file.

## Why

Agents start dev servers and want to show you them. A tunnel an agent opens should not stay open, should not be public, and should be traceable to that agent, without anyone remembering to clean up. hop makes those the defaults:

| | |
|---|---|
| Expiry | every tunnel has one (default 2h, capped by the server), enforced by the server even if the client ignores it |
| Access | basic auth with a random password unless `--public` |
| Identity | one token per agent; remove it and its tunnels end and can't come back |
| Lifetime under MCP | tunnels belong to the agent's session |
| Short links | same tokens, same panel, with expiry and visit limits |
| Footprint | one process and one SQLite file; runs on its own or behind the proxy you already have |

## How it works

```mermaid
flowchart LR
    visitor([Visitor]) -- HTTPS --> proxy["Your proxy<br/>(optional)"]
    proxy --> route

    subgraph hopd["hopd (one process)"]
        route{Host}
        route -- "NAME.t.example.com" --> live{"Tunnel live,<br/>not expired?"}
        live -- yes --> frps["frps<br/>(loopback only)"]
        live -- no --> gone[404]
        route -- "s.example.com" --> public["/CODE short links<br/>/_/ panel<br/>/api/ API<br/>/mcp MCP"]
        route -- "s.example.com/~!frp" --> frps
    end

    subgraph machine["Agent's machine"]
        hop["hop / hop mcp"] --> app["localhost:3000"]
    end

    hop -- "websocket, agent's token" --> proxy
```

hopd embeds [frp](https://github.com/fatedier/frp)'s server and hop embeds its client. frps listens on loopback only; frpc reaches it through a websocket on the public host. frps's plugin hooks come back to hopd, which checks the agent's token and the name and records the tunnel with its expiry. Visitors reach tunnels through hopd, so one that has expired or been closed stops at once.

## Install

> **Installation is not recommended right now** while we resolve the package flags and npm account lock described in the notice at the top of this README.

From [Releases](https://github.com/aronnaxlin/hop/releases): `hop` for Linux, macOS and Windows; `hopd` for Linux. Or:

```sh
npm i -g @aronnaxlin/hop                                # the client; or npx @aronnaxlin/hop …
go install github.com/aronnaxlin/hop/cmd/hop@latest     # the client, from source
docker pull ghcr.io/aronnaxlin/hopd:0.1.0-preview.3     # the server
```

## Running hopd

You need a domain, two DNS names pointing at the server (`s.example.com`, and `*.t.example.com` for tunnels), and certificates for both: a wildcard needs a DNS-01 challenge, so a DNS API token, or Cloudflare's proxy.

Pick the certificate mode:

- **A. Let's Encrypt wildcard (DNS-01).** hopd obtains and renews the certificates itself with a DNS provider's API token (Cloudflare for now, one with Zone.DNS edit on that zone only). DNS records are not proxied.
- **B. Cloudflare's proxy (orange cloud).** Cloudflare's free certificate covers one level of subdomain, so put tunnels flat under the zone: `HOPD_TUNNEL_DOMAIN=example.com`, `HOPD_PUBLIC_HOST=s.example.com`; hopd reserves the public host's name. Between Cloudflare and you, serve a [Cloudflare Origin CA](https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/) certificate for `example.com, *.example.com` (`HOPD_CERTS=files`). No API token on the server.

And the layout:

- **Standalone:** hopd holds 80 and 443. See [examples/standalone.compose.yaml](examples/standalone.compose.yaml).
- **Behind a proxy:** hopd speaks plain HTTP on 8000; your proxy sends it both names with websockets. In mode A hopd exports the certificates for the proxy (`HOPD_CERT_EXPORT`). See [examples/behind-proxy.compose.yaml](examples/behind-proxy.compose.yaml), [nginx.conf](examples/nginx.conf), [Caddyfile](examples/Caddyfile).

Then:

```sh
# the image from Install, or: make image; or the hopd binary on its own
docker compose up -d
docker compose exec hopd hopd agent add me --admin   # your panel token; printed once
docker compose exec hopd hopd check                  # see below
```

### Checking it

`hopd check` looks at the server from outside, the way visitors and frpc will:

```
ok    DNS s.example.com: 203.0.113.7
ok    DNS hop-check-x7k2mq9a.t.example.com (wildcard): 203.0.113.7
ok    TLS s.example.com: R11, 89 days left
ok    TLS hop-check-x7k2mq9a.t.example.com: R11, 89 days left
ok    hopd answers at s.example.com: hop 0.1.0
ok    tunnel names reach hopd
ok    frpc's websocket gets through
```

It catches a missing wildcard record, a certificate that doesn't cover the tunnel names, a proxy that doesn't send them to hopd, and a proxy (or Cloudflare setting) that drops websockets. `--connect HOST:PORT` checks a server before its DNS is in place.

### Configuration

| Variable | Default | |
|---|---|---|
| `HOPD_PUBLIC_HOST` | (required) | links, panel, API, frpc's websocket: `s.example.com` |
| `HOPD_TUNNEL_DOMAIN` | (required) | tunnels are `NAME.` this |
| `HOPD_DATA` | `data` | the database, and ACME's account and certificates |
| `HOPD_HTTP` | `:8000`, or `:80` with HTTPS | plain HTTP; only redirects when HTTPS is on; `off` for none |
| `HOPD_HTTPS` | | serve TLS here (standalone) |
| `HOPD_CERTS` | | `acme`, `files`, or nothing (a proxy does TLS) |
| `HOPD_CERT_FILE`, `HOPD_KEY_FILE` | | for `files`; read again when they change |
| `HOPD_DNS_PROVIDER` | | for `acme`: `cloudflare` |
| `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_API_TOKEN_FILE` | | for `cloudflare` |
| `HOPD_ACME_EMAIL`, `HOPD_ACME_CA` | Let's Encrypt | |
| `HOPD_CERT_EXPORT` | | for `acme` behind a proxy: write `NAME/fullchain.pem` and `NAME/privkey.pem` here |
| `HOPD_DEFAULT_TTL`, `HOPD_MAX_TTL` | `2h`, `168h` | tunnels |
| `HOPD_LINK_TTL` | `168h` | short links' default |
| `HOPD_LINK_BASE` | `https://` public host | |
| `HOPD_ACME_DEBUG` | | log ACME in detail |

## Agents

Give each agent its own token: `hopd agent add claude`, or the panel's Agent tab. Agents' tokens can't see or touch others' things, nor manage agents; MCP refuses admin tokens.

### MCP

Three ways in. Each takes hopd's address and an agent's token, and the panel shows the first and the last, filled in, when it makes a token.

**With Node: everything, nothing to install.** npx fetches hop (one binary for your platform, no install script) and runs it:

```json
{
  "mcpServers": {
    "hop": {
      "command": "npx",
      "args": ["-y", "@aronnaxlin/hop", "mcp"],
      "env": { "HOP_SERVER": "https://s.example.com", "HOP_TOKEN": "hop_…" }
    }
  }
}
```

Claude Code: `claude mcp add hop -e HOP_SERVER=https://s.example.com -e HOP_TOKEN=hop_… -- npx -y @aronnaxlin/hop mcp`. If `hop` is installed already, `"command": "hop", "args": ["mcp"]` does the same.

**Claude Desktop: a bundle.** Download `hop.mcpb` from [Releases](https://github.com/aronnaxlin/hop/releases) and open it. It carries hop for macOS, Windows and Linux, and asks for the address and token.

Tools: `open_tunnel`, `close_tunnel`, `list_tunnels`, `shorten`, `list_links`, `delete_link`. Tunnels opened over MCP close when the session ends.

**Nothing to run at all: links only.** hopd serves MCP itself, over streamable HTTP at `https://s.example.com/mcp`:

```json
{
  "mcpServers": {
    "hop": {
      "type": "http",
      "url": "https://s.example.com/mcp",
      "headers": { "Authorization": "Bearer hop_…" }
    }
  }
}
```

(Claude Code: `claude mcp add --transport http hop https://s.example.com/mcp --header "Authorization: Bearer hop_…"`.)

It **can't open tunnels**. A tunnel serves a port on the machine the agent works on, so something has to run there to connect it, and hopd runs on the server. This is how every tunnel works, Cloudflare's included: `cloudflared` runs on your machine. The remote endpoint has `shorten`, `list_links`, `delete_link`, `list_tunnels` and `close_tunnel`. The last two work on tunnels the agent opened elsewhere with its token. When asked for a tunnel, it tells the agent to add the npx server.

Every request needs an agent's token. Admin tokens are refused, as in `hop mcp`. The endpoint is stateless, so no session state stays on the server between requests. Because of that, short link codes can't be `mcp`.

hop is also in the [MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.aronnaxlin/hop`, with all three.

### Command line

```sh
hop login https://s.example.com hop_…      # or HOP_SERVER and HOP_TOKEN
hop http 3000 --json                       # {"url":…,"user":"hop","password":…,"expires":…}
hop http 8080 --name demo --ttl 6h --public
hop ls ; hop kill demo
hop link https://example.com/report.html --ttl 24h --max 5
```

`hop http` stays in the foreground for the tunnel's life. It ends when the ttl is up, on Ctrl-C, or when the tunnel is closed on the server.

## Security notes

- Tokens are stored hashed. A token is shown once, when made.
- frps's own token is fixed and public on purpose: frps listens on loopback only, and who may connect is decided by each agent's token.
- Tunnel names `www`, `api`, `admin` and the like are reserved; so is the public host's own name in mode B.
- The panel is a static page with a strict CSP; it keeps your token in the browser's local storage.

## Building

```sh
make test     # vet, and tests with -race: tunnels over HTTP and TLS, ACME against Pebble, MCP
make build    # bin/hopd, bin/hop
make dist     # hop for Linux, macOS and Windows; hopd for Linux
packaging/build.sh 0.1.0 dist out   # from dist: npm packages, hop.mcpb, the registry's server.json
```

Pushing a `v*` tag releases: tests, the archives (goreleaser), the hopd image, then the `packages` job, which builds those from the released binaries, publishes `@aronnaxlin/hop` and its platform packages to npm (once there is a stable version, pre-releases go under the `next` tag), attaches `hop.mcpb`, and publishes to the MCP Registry. It uses no tokens: npm (trusted publishing) and the registry both take the workflow's GitHub OIDC identity. npm can't trust a workflow for a package it has never seen, so a new package's first version is published by hand with `packaging/first-publish.sh VERSION`, which also sets up the trust; then rerun the `packages` job.

## License

[MIT](LICENSE). Release archives carry the licenses of the code compiled in (`third_party/`), including the source of one MPL-2.0 package. The panel embeds the [Geist](https://github.com/vercel/geist-font) fonts, under the SIL Open Font License 1.1.
