#!/usr/bin/env bash
# Builds what hop is distributed as besides its release archives, from the
# binaries `make dist` (or the release) made:
#
#   OUT/npm/hop             @aronnaxlin/hop: a launcher that runs the next
#   OUT/npm/hop-PLATFORM    @aronnaxlin/hop-linux-x64 and so on: one binary each
#   OUT/hop.mcpb            an MCP Bundle, for Claude Desktop and the like
#   OUT/server.json         the MCP Registry's entry, pointing at both
#
# usage: packaging/build.sh VERSION BIN_DIR OUT_DIR
#
# VERSION is without the v (0.1.0). BIN_DIR has hop-GOOS-GOARCH[.exe], and may
# have third_party/ (the licenses goreleaser collects), shipped alongside.
set -euo pipefail

version=${1:?usage: build.sh VERSION BIN_DIR OUT_DIR}
bins=$(cd "${2:?BIN_DIR}" && pwd)
out=${3:?OUT_DIR}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
version=${version#v}
mcpb_cli=@anthropic-ai/mcpb@2.1.2

rm -rf "$out"
mkdir -p "$out/npm"
out=$(cd "$out" && pwd)

# Go's names for platforms, and npm's (process.platform-process.arch).
declare -A npm_name=(
  [linux-amd64]=linux-x64 [linux-arm64]=linux-arm64
  [darwin-amd64]=darwin-x64 [darwin-arm64]=darwin-arm64
  [windows-amd64]=win32-x64 [windows-arm64]=win32-arm64
)

legal() { # copy the licenses into $1
  cp "$root/LICENSE" "$1/"
  if [ -d "$bins/third_party" ]; then
    cp -R "$bins/third_party" "$1/"
  fi
}

optional='{}'
for go in "${!npm_name[@]}"; do
  ext=; [[ $go == windows-* ]] && ext=.exe
  src="$bins/hop-$go$ext"
  if [ ! -f "$src" ]; then
    echo "build.sh: no $src, skipping $go" >&2
    continue
  fi
  name=${npm_name[$go]}
  dir="$out/npm/hop-$name"
  mkdir -p "$dir/bin"
  cp "$src" "$dir/bin/hop$ext"
  chmod +x "$dir/bin/hop$ext"
  legal "$dir"
  jq -n --arg name "@aronnaxlin/hop-$name" --arg v "$version" \
    --arg os "${name%-*}" --arg cpu "${name#*-}" '{
      name: $name, version: $v,
      description: "hop for \($os)-\($cpu); install @aronnaxlin/hop instead",
      license: "MIT",
      repository: {type: "git", url: "git+https://github.com/aronnaxlin/hop.git"},
      os: [$os], cpu: [$cpu],
      files: ["bin", "LICENSE", "third_party"],
      preferUnplugged: true
    }' > "$dir/package.json"
  printf 'hop %s for %s. Install `@aronnaxlin/hop`, which picks this for you.\n' "$version" "$name" > "$dir/README.md"
  optional=$(jq --arg k "@aronnaxlin/hop-$name" --arg v "$version" '. + {($k): $v}' <<<"$optional")
done
if [ "$optional" = '{}' ]; then
  echo "build.sh: no binaries in $bins" >&2
  exit 1
fi

main="$out/npm/hop"
cp -R "$here/npm/hop" "$main"
cp "$root/LICENSE" "$main/"
jq --arg v "$version" --argjson opt "$optional" \
  '.version = $v | .optionalDependencies = ($opt | to_entries | sort_by(.key) | from_entries) | .files += ["LICENSE"]' \
  "$here/npm/hop/package.json" > "$main/package.json"

# The bundle: every desktop platform's binary, and a launcher that picks one.
b="$out/mcpb"
mkdir -p "$b/server"
jq --arg v "$version" '.version = $v' "$here/mcpb/manifest.json" > "$b/manifest.json"
cp "$here/mcpb/hop" "$b/server/hop"
for go in darwin-arm64 darwin-amd64 linux-amd64 linux-arm64; do
  [ -f "$bins/hop-$go" ] && cp "$bins/hop-$go" "$b/server/"
done
cp "$bins/hop-windows-amd64.exe" "$b/server/hop.exe"
chmod +x "$b/server/"*
legal "$b"
npx -y "$mcpb_cli" validate "$b/manifest.json"
npx -y "$mcpb_cli" pack "$b" "$out/hop.mcpb"
rm -rf "$b"

sha=$(sha256sum "$out/hop.mcpb" | cut -d' ' -f1)
jq --arg v "$version" --arg sha "$sha" \
  --arg url "https://github.com/aronnaxlin/hop/releases/download/v$version/hop.mcpb" '
  .version = $v
  | .packages |= map(
      if .registryType == "npm" then .version = $v
      else .identifier = $url | .fileSha256 = $sha end)' \
  "$here/server.json" > "$out/server.json"

echo "built $version in $out"
