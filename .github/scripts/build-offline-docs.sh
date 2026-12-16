#!/usr/bin/env bash
# Builds the offline HTML documentation of the package from the wiki (wiki/*.md) with pandoc.
#
# Usage: .github/scripts/build-offline-docs.sh [package-dir] [version-label]
#   package-dir    the folder that is zipped: README.html and docs/ are written in it (default: src)
#   version-label  shown on every page, e.g. the release tag (default: dev)
#
# Home.md becomes docs/index.html and _Sidebar.md the menu of every page.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
wiki_dir="$repo_root/wiki"
assets_dir="$repo_root/.github/offline-docs"
package_dir="${1:-$repo_root/scripts}"
version="${2:-dev}"
out_dir="$package_dir/docs"

command -v pandoc >/dev/null || { echo "pandoc is required" >&2; exit 1; }

export WIKI_DIR="$wiki_dir"
reader="gfm+gfm_auto_identifiers"
standalone=(--standalone --embed-resources --template "$assets_dir/template.html" --css "$assets_dir/style.css" --variable "version=$version")

rm -rf "$out_dir" "$package_dir/README.html"
mkdir -p "$out_dir"

sidebar="$(mktemp)"
trap 'rm -f "$sidebar"' EXIT
pandoc -f "$reader" -t html --lua-filter "$assets_dir/rewrite-links.lua" "$wiki_dir/_Sidebar.md" -o "$sidebar"

for md in "$wiki_dir"/*.md; do
  name="$(basename "$md" .md)"
  [[ "$name" == _* ]] && continue

  target="$name"
  title="$(sed -n 's/^# *//p' "$md" | head -n 1)"
  [[ "$name" == "Home" ]] && target="index" title="Home"

  pandoc -f "$reader" -t html5 "${standalone[@]}" \
    --lua-filter "$assets_dir/rewrite-links.lua" \
    --include-before-body "$sidebar" \
    --metadata "pagetitle=${title:-$name}" \
    "$md" -o "$out_dir/$target.html"
done

sed "s|@VERSION@|$version|" "$assets_dir/readme.md" |
  pandoc -f "$reader" -t html5 "${standalone[@]}" --metadata "pagetitle=README" -o "$package_dir/README.html"

echo "Offline documentation written to $package_dir (README.html and docs/)"
