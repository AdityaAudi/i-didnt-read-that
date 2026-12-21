#!/bin/sh
# Release i-didnt-read-that: run the tests, push main, wait for every CI job (Windows included) to pass, and only
# then create and push the tag. The tag is what `rev:` in pre-commit configs and the marketplace point people at,
# so it must never land on a commit CI hasn't passed.
# Usage: scripts/release.sh        (the version comes from idrt/__init__.py)
set -eu
cd "$(dirname "$0")/.."

version=$(python3 -c 'import idrt; print(idrt.__version__)')
tag="v$version"

[ -z "$(git status --porcelain)" ] || { echo "Commit or stash your changes first."; exit 1; }
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || { echo "Release from main."; exit 1; }
if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
    echo "$tag already exists. Bump the version first."
    exit 1
fi

python3 -m pytest -q
git push origin main
sha=$(git rev-parse HEAD)

echo "Waiting for CI to start on $sha…"
run=""
for _ in $(seq 1 24); do
    run=$(gh run list --commit "$sha" --limit 1 --json databaseId --jq '.[0].databaseId // empty')
    [ -n "$run" ] && break
    sleep 5
done
[ -n "$run" ] || { echo "No CI run found for $sha after 2 minutes. Not tagging."; exit 1; }

if ! gh run watch "$run" --exit-status; then
    echo "CI failed on $sha. Not tagging $tag."
    exit 1
fi

git tag "$tag"
git push origin "$tag"
echo "Released $tag. Teammates: claude plugin update i-didnt-read-that@i-didnt-read-that, then restart Claude Code."
