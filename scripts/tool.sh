#!/bin/sh
# Runs a pinned tool: scripts/tool.sh NAME ARGS...
# The first run downloads the release named in tools.txt, checks its SHA-256
# and keeps the program in a cache that every worktree shares. The laptop, the
# git hooks and GitHub Actions all use this, so they run the same versions.
set -eu

if [ $# -eq 0 ]; then
    echo "usage: scripts/tool.sh NAME ARGS..." >&2
    exit 2
fi
name=$1
shift

if [ "$(uname -sm)" != "Linux x86_64" ]; then
    echo "tool.sh: tools.txt only has linux amd64 builds, this is $(uname -sm)" >&2
    exit 1
fi

list=$(dirname "$0")/tools.txt
sha256=$(awk -v name="$name" '$1 == name { print $2 }' "$list")
url=$(awk -v name="$name" '$1 == name { print $3 }' "$list")
if [ -z "$url" ]; then
    echo "tool.sh: $name is not in $list" >&2
    exit 1
fi

# The checksum is part of the folder name, so a new pin never runs an old copy.
cache=${XDG_CACHE_HOME:-$HOME/.cache}/no-way-out
dir=$cache/$name-$sha256

if [ ! -x "$dir/$name" ]; then
    mkdir -p "$cache"
    # Inside the cache, so that the last step is a rename on the same disk.
    tmp=$(mktemp -d "$cache/download.XXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    # sh skips the EXIT trap when a signal such as Ctrl-C kills it, so exit normally.
    trap 'exit 1' INT TERM
    echo "tool.sh: downloading $url" >&2
    curl --fail --silent --show-error --location --retry 3 -o "$tmp/archive" "$url"
    echo "$sha256  $tmp/archive" | sha256sum --check --quiet - >&2

    mkdir "$tmp/files"
    case $url in
    # Python, because unzip is not installed everywhere.
    *.zip) python3 -m zipfile -e "$tmp/archive" "$tmp/files" ;;
    *) tar -xf "$tmp/archive" -C "$tmp/files" ;;
    esac
    # Some archives put the program at the top, others inside a folder.
    program=$(find "$tmp/files" -type f -name "$name")
    chmod 0755 "$program"
    mkdir -p "$dir"
    # A rename is all or nothing: a hook running in another worktree sees
    # either no program or the whole one.
    mv -f "$program" "$dir/$name"

    # exec below replaces this shell, and then the trap would never run.
    rm -rf "$tmp"
    trap - EXIT
fi

exec "$dir/$name" "$@"
