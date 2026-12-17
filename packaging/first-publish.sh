#!/usr/bin/env bash
# Publishes hop's npm packages by hand, once: npm can't trust a workflow for
# a package it has never seen. Then it makes release.yml their trusted
# publisher, so every later version comes from CI with no token.
#
# usage: packaging/first-publish.sh VERSION   (a released one, like 0.1.0-preview.3)
#
# It packs the released binaries, so npm has the same bytes as the release.
# It signs you in to npm in the browser (npm login), and npm asks there for
# your second factor when publishing; trusted publishing needs 2FA on.
set -euo pipefail

version=${1:?usage: first-publish.sh VERSION}
version=${version#v}
repo=aronnaxlin/hop
here=$(cd "$(dirname "$0")" && pwd)

need=11.15.0
have=$(npm --version)
if [ "$(printf '%s\n%s\n' "$need" "$have" | sort -V | head -1)" != "$need" ]; then
  echo "npm $have is too old for npm trust: npm install -g npm@^$need" >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
echo "== the released binaries of v$version"
gh release download "v$version" -R "$repo" -p 'hop_*' -D "$work/archives"
"$here/unpack.sh" "$work/archives" "$work/bin"
"$here/build.sh" "$version" "$work/bin" "$work/out" >/dev/null

if ! who=$(npm whoami 2>/dev/null); then
  echo "== npm login"
  npm login --auth-type=web
  who=$(npm whoami)
fi
echo "signed in to npm as $who"

tag=latest
stable=$(npm view @aronnaxlin/hop dist-tags.latest 2>/dev/null || true)
case "$version" in *-*) case "$stable" in ""|*-*) ;; *) tag=next ;; esac ;; esac

names=()
for d in "$work"/out/npm/hop-* "$work"/out/npm/hop; do
  name=$(jq -r .name "$d/package.json")
  names+=("$name")
  if npm view "$name@$version" version >/dev/null 2>&1; then
    echo "== $name@$version is there"
    continue
  fi
  echo "== publish $name@$version ($tag)"
  (cd "$d" && npm publish --access public --tag "$tag")
done

for name in "${names[@]}"; do
  echo "== trust $repo's release.yml to publish $name"
  npm trust github "$name" --repo "$repo" --file release.yml --allow-publish --yes
done

echo
echo "Done. Now rerun the release's packages job (it skips what's on npm):"
echo "  gh run rerun --failed -R $repo \$(gh run list -R $repo -w release -L 1 --json databaseId -q '.[0].databaseId')"
