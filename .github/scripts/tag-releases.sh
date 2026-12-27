#!/usr/bin/env bash
# Tag every crate whose Cargo.toml version has no tag yet, and start its release.
# Each crate is versioned on its own: <crate>/v<version>.
set -euo pipefail

CRATES=(veracode-api verascan veraaudit veracmek)
SUMMARY="${GITHUB_STEP_SUMMARY:-/dev/stdout}"

crate_version() {
  grep -m1 '^version = ' "$1/Cargo.toml" | cut -d'"' -f2
}

failed=0
{
  echo "## Releases"
  echo "| Crate | Version | Result |"
  echo "|---|---|---|"
} >> "$SUMMARY"

for crate in "${CRATES[@]}"; do
  version=$(crate_version "$crate")
  if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "::error::$crate has an unexpected version: '$version'"
    echo "| $crate | $version | invalid version |" >> "$SUMMARY"
    failed=1
    continue
  fi

  tag="$crate/v$version"
  if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
    echo "| $crate | $version | already tagged |" >> "$SUMMARY"
    continue
  fi

  echo "Tagging $tag"
  git tag -a "$tag" -m "$crate $version"
  if ! git push origin "refs/tags/$tag"; then
    git tag -d "$tag"
    echo "::error::Could not push $tag"
    echo "| $crate | $version | tag push failed |" >> "$SUMMARY"
    failed=1
    continue
  fi

  # Tags pushed with GITHUB_TOKEN do not trigger workflows, so start the release here.
  if gh workflow run multiplatform.yml --ref "$tag"; then
    echo "| $crate | $version | tagged, release started |" >> "$SUMMARY"
  else
    # Remove the tag so that re-running this job tries again.
    git push origin --delete "refs/tags/$tag"
    git tag -d "$tag"
    echo "::error::Could not start the release for $tag; tag removed"
    echo "| $crate | $version | release failed to start, tag removed |" >> "$SUMMARY"
    failed=1
  fi
done

{
  echo
  echo "## Unreleased changes"
  echo "Commits since each tool's current release. Bump the tool's version to ship them."
  echo
  echo "| Tool | Released | Own code | veracode-api | Cargo.lock |"
  echo "|---|---|---|---|---|"
  for crate in "${CRATES[@]}"; do
    [[ "$crate" == veracode-api ]] && continue
    version=$(crate_version "$crate")
    tag="$crate/v$version"
    git rev-parse -q --verify "refs/tags/$tag" >/dev/null || continue
    own=$(git rev-list --count "$tag..HEAD" -- "$crate/src" "$crate/Cargo.toml")
    api=$(git rev-list --count "$tag..HEAD" -- veracode-api/src veracode-api/Cargo.toml)
    lock=$(git rev-list --count "$tag..HEAD" -- Cargo.lock)
    echo "| $crate | $version | $own | $api | $lock |"
  done
} >> "$SUMMARY"

exit "$failed"
