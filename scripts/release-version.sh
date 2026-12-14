#!/usr/bin/env bash
# Picks the version for the Release button (.github/workflows/release.yml) and, if it differs
# from Cargo.toml, writes it into Cargo.toml + Cargo.lock and pushes that commit to main.
#
#   scripts/release-version.sh [X.Y.Z]
#
# Empty argument: the Cargo.toml version if it has no tag yet (a release that failed after its
# version commit), otherwise the last number + 1. The version must be X.Y.Z, have no tag yet and
# be higher than every released vX.Y.Z tag. Writes tag=vX.Y.Z and sha=<commit to release> to
# $GITHUB_OUTPUT. RELEASE_DRY_RUN=1 makes the commit but does not push (for trying it locally).
set -euo pipefail

cd "$(dirname "$0")/.."
input=${1#v}
out=${GITHUB_OUTPUT:-/dev/stdout}

err() {
  echo "::error::$*" >&2
  exit 1
}
valid() { [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; }
# newer A B: A is a higher version than B
newer() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" = "$1" ]; }
read_version() { sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml; }

cur=$(read_version)
valid "$cur" || err "cannot read [workspace.package] version from Cargo.toml: '$cur'"

# Released versions, from the remote (the source of truth for what exists).
remote_tags=$(git ls-remote --tags --refs origin 'v*') || err "Could not read remote tags"
mapfile -t tags < <(printf '%s\n' "$remote_tags" | sed -nE 's|.*refs/tags/v([0-9]+\.[0-9]+\.[0-9]+)$|\1|p' | sort -V)
last=
if [ ${#tags[@]} -gt 0 ]; then last=${tags[-1]}; fi
released() { printf '%s\n' "${tags[@]}" | grep -qxF "$1"; }

if [ -n "$input" ]; then
  new=$input
  valid "$new" || err "version must look like 1.2.3: '$1'"
elif ! released "$cur"; then
  new=$cur
  echo "Cargo.toml's $cur has no tag yet; releasing it as it is."
else
  IFS=. read -r major minor patch <<<"$cur"
  new="$major.$minor.$((patch + 1))"
fi

released "$new" && err "v$new is already released. Leave the version empty or give a higher one."
[ -z "$last" ] || newer "$new" "$last" || err "$new is not higher than the last release v$last."
[ "$new" = "$cur" ] || newer "$new" "$cur" || err "$new is lower than Cargo.toml's $cur (not released yet). Give $cur or higher, or leave it empty."

if [ "$new" != "$cur" ]; then
  sed -i "/^\[workspace.package\]/,/^\[/s/^version = \".*\"/version = \"$new\"/" Cargo.toml
  [ "$(read_version)" = "$new" ] || err "could not write $new into Cargo.toml"
  # Only the workspace's own packages change in Cargo.lock (one version line out and one in
  # for each member); dependencies stay where they are.
  cargo update --workspace --quiet
  members=$(cargo metadata --no-deps --format-version 1 | jq '.packages | length')
  changed=$(git diff --numstat Cargo.lock | awk '{print $1 + $2}')
  [ "${changed:-0}" -le $((members * 2)) ] || {
    git diff Cargo.lock
    err "cargo update changed more than the workspace versions in Cargo.lock"
  }
  cargo metadata --locked --format-version 1 >/dev/null

  git config user.name "github-actions[bot]"
  git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
  git commit -q -m "chore(release): v$new" -m "Version $cur -> $new by the Release button." Cargo.toml Cargo.lock
  if [ -z "${RELEASE_DRY_RUN:-}" ]; then
    git push -q origin HEAD:main || err "main moved or push failed. Restart from main."
  fi
  echo "Cargo.toml: $cur -> $new"
fi

echo "tag=v$new" >>"$out"
echo "sha=$(git rev-parse HEAD)" >>"$out"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  echo "### Version v$new (Cargo.toml was $cur, last release ${last:+v}${last:-none})" >>"$GITHUB_STEP_SUMMARY"
fi
