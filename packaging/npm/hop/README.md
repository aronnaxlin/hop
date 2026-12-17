# @aronnaxlin/hop

[hop](https://github.com/aronnaxlin/hop)'s client on npm: quick tunnels and short links on your own hopd server, as a command and an MCP server. npm installs the one binary built for your platform; there's no install script.

As an MCP server, with nothing installed first:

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

Or as a command: `npx @aronnaxlin/hop http 3000`, or `npm i -g @aronnaxlin/hop` and then `hop help`.

HOP_SERVER is your hopd's address; HOP_TOKEN is an agent's token from `hopd agent add NAME` or the panel. See the [README](https://github.com/aronnaxlin/hop#mcp).
