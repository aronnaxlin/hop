#!/usr/bin/env bash
# Downloads the MCP Registry's mcp-publisher for Linux amd64 into the current
# directory, and checks its Sigstore signature first (needs cosign).
#
# usage: packaging/get-mcp-publisher.sh VERSION   (like v1.8.34)
set -euo pipefail

version=${1:?usage: get-mcp-publisher.sh VERSION}
archive=mcp-publisher_linux_amd64.tar.gz
base_url="https://github.com/modelcontextprotocol/registry/releases/download/$version"
curl -fsSL -o "$archive" "$base_url/$archive"
curl -fsSL -o "$archive.sigstore.json" "$base_url/$archive.sigstore.json"
cosign verify-blob --bundle "$archive.sigstore.json" \
  --certificate-identity "https://github.com/modelcontextprotocol/registry/.github/workflows/release.yml@refs/tags/$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$archive"
tar xzf "$archive" mcp-publisher
rm -f "$archive" "$archive.sigstore.json"
