#!/bin/sh
# Put the pinned ADF specification in .adf-spec/, which git ignores.
#
# The pin is adf-spec.toml at the root of the repository.
#   ADF_SPEC_SOURCE  fetch from this local clone or URL in place of the pinned repository
#   ADF_SPEC_COMMIT  fetch this commit in place of the pinned one, to try a proposed change
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
pin="$root/adf-spec.toml"
field() { sed -n "s/^$1 = \"\\(.*\\)\"\$/\\1/p" "$pin"; }

source=${ADF_SPEC_SOURCE:-$(field repository)}
commit=${ADF_SPEC_COMMIT:-$(field commit)}
version=$(field version)
dest="$root/.adf-spec"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

git clone --quiet --no-checkout "$source" "$tmp/repo"
if ! git -C "$tmp/repo" cat-file -e "$commit^{commit}" 2>/dev/null; then
  echo "commit $commit is not in $source" >&2
  exit 1
fi

mkdir "$tmp/tree"
git -C "$tmp/repo" archive "$commit" | tar -x -C "$tmp/tree"

found=$(cat "$tmp/tree/VERSION")
if [ -z "${ADF_SPEC_COMMIT:-}" ] && [ "$found" != "$version" ]; then
  echo "adf-spec.toml says version $version and the commit holds $found" >&2
  exit 1
fi

rm -rf "$dest"
mv "$tmp/tree" "$dest"
echo "specification $found at commit $commit is in .adf-spec/"
