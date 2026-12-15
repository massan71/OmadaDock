#!/bin/bash
# Build, verify and publish an OmadaDock release on GitHub.
#
#   scripts/release.sh <version> <notes.md> [--yes]
#
#   <version>   e.g. 1.1 or 1.1.1 (the tag will be v<version>)
#   <notes.md>  release notes ("What's new"); the install steps and the
#               zip's SHA-256 are appended automatically
#   --yes       publish without asking for confirmation
#
# If massan71/homebrew-tap is checked out next to this repository (or at
# $HOMEBREW_TAP_DIR), its OmadaDock cask is updated and pushed too.
#
# Steps: checks the repository, builds a clean universal app (build number =
# number of commits), zips it without Finder/iCloud attributes, verifies the
# unzipped app, then (after confirmation) tags, pushes and creates the GitHub
# release. Nothing is pushed if any check fails.
#
# Optional: RELEASE_COMMIT_TRAILER is appended to the Homebrew cask commit message.

set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

VERSION="${1:-}"
NOTES="${2:-}"
YES="${3:-}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || die "usage: scripts/release.sh <version> <notes.md> [--yes]"
[[ -f "$NOTES" ]] || die "notes file not found: $NOTES"
NOTES="$(cd "$(dirname "$NOTES")" && pwd)/$(basename "$NOTES")"
TAG="v$VERSION"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# --- Repository checks -------------------------------------------------------
command -v gh >/dev/null || die "GitHub CLI (gh) is not installed"
gh auth status >/dev/null 2>&1 || die "gh is not logged in (run: gh auth login)"
[[ "$(git branch --show-current)" == "main" ]] || die "not on main"
[[ -z "$(git status --porcelain)" ]] || die "working tree has uncommitted changes"
git fetch -q origin
[[ "$(git rev-parse HEAD)" == "$(git rev-parse origin/main)" ]] || die "main is not in sync with origin/main"
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && die "tag $TAG already exists"
git ls-remote --exit-code --tags origin "refs/tags/$TAG" >/dev/null 2>&1 && die "tag $TAG already exists on GitHub"
TAP_DIR="${HOMEBREW_TAP_DIR:-$ROOT/../homebrew-tap}"
CASK="$TAP_DIR/Casks/omadadock.rb"
if [[ -f "$CASK" && -n "$(git -C "$TAP_DIR" status --porcelain)" ]]; then
  die "Homebrew tap $TAP_DIR has uncommitted changes"
fi

# --- Build -------------------------------------------------------------------
BUILD="$(git rev-list --count HEAD)"
OUT="build/release"
rm -rf "$OUT" .build OmadaDock.app
echo "Building universal OmadaDock $VERSION (build $BUILD)…"
VERSION="$VERSION" BUILD="$BUILD" ./build-app.sh >/dev/null

# Finder/iCloud extended attributes break the signature check, so copy without them
mkdir -p "$OUT/stage"
ditto --norsrc --noextattr --noacl OmadaDock.app "$OUT/stage/OmadaDock.app"
ZIP="$OUT/OmadaDock-$VERSION.zip"
ditto -c -k --norsrc --noextattr --keepParent "$OUT/stage/OmadaDock.app" "$ZIP"

# --- Verify the unzipped app -------------------------------------------------
CHECK="$(mktemp -d)"
ditto -x -k "$ZIP" "$CHECK"
APP="$CHECK/OmadaDock.app"
codesign --verify --deep --strict "$APP" || die "signature check failed"
ARCHS="$(lipo -archs "$APP/Contents/MacOS/OmadaDock")"
[[ "$ARCHS" == *arm64* && "$ARCHS" == *x86_64* ]] || die "not a universal binary: $ARCHS"
APP_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist")"
[[ "$APP_VERSION" == "$VERSION" ]] || die "app reports version $APP_VERSION"
rm -rf "$CHECK"
SHA="$(shasum -a 256 "$ZIP" | cut -d' ' -f1)"
echo "Verified: signature, $ARCHS, version $APP_VERSION"
echo "$ZIP ($(du -h "$ZIP" | cut -f1)) SHA-256 $SHA"

# --- Release notes -----------------------------------------------------------
FULL_NOTES="$OUT/notes.md"
{
  cat "$NOTES"
  cat <<NOTES_EOF

## Install

With Homebrew: \`brew install --cask massan71/tap/omadadock\` (or \`brew upgrade --cask omadadock\`).

Or by hand:

1. Download \`OmadaDock-$VERSION.zip\`, unzip it and move \`OmadaDock.app\` to \`/Applications\` (replace the old version).
2. **This build is not notarized** (ad-hoc signed, no Apple Developer ID). The first time, macOS blocks it: go to **System Settings → Privacy & Security** and click **Open Anyway**.
3. Allow **Local Network** access when asked, or the controller can't be reached.

Requires macOS 14 or later. Universal binary (Apple Silicon and Intel).

SHA-256 of \`OmadaDock-$VERSION.zip\`:
\`$SHA\`

This project is independent and not affiliated with TP-Link.
NOTES_EOF
} > "$FULL_NOTES"

# --- Publish -----------------------------------------------------------------
if [[ "$YES" != "--yes" ]]; then
  read -r -p "Tag and publish $TAG on GitHub? [y/N] " answer
  [[ "$answer" == "y" || "$answer" == "Y" ]] || { echo "Not published."; exit 1; }
fi

git tag -a "$TAG" -m "OmadaDock $VERSION"
git push -q origin "$TAG"
gh release create "$TAG" "$ZIP" --title "OmadaDock $VERSION" --notes-file "$FULL_NOTES" --verify-tag

# Confirm GitHub has the same file
REMOTE_SHA="$(gh release view "$TAG" --json assets --jq '.assets[0].digest' | sed 's/^sha256://')"
[[ "$REMOTE_SHA" == "$SHA" ]] || die "uploaded file checksum differs: $REMOTE_SHA"
echo "Published $TAG: $(gh release view "$TAG" --json url --jq .url)"

# --- Homebrew cask -----------------------------------------------------------
if [[ -f "$CASK" ]]; then
  git -C "$TAP_DIR" pull -q --ff-only
  sed -i '' -E "s/^  version \"[^\"]*\"/  version \"$VERSION\"/; s/^  sha256 \"[^\"]*\"/  sha256 \"$SHA\"/" "$CASK"
  grep -q "version \"$VERSION\"" "$CASK" && grep -q "sha256 \"$SHA\"" "$CASK" \
    || { echo "warning: could not update $CASK; update it by hand" >&2; git -C "$TAP_DIR" checkout -q -- Casks/omadadock.rb; exit 0; }
  ruby -c "$CASK" >/dev/null
  CASK_MESSAGE="Update OmadaDock to $VERSION"
  [[ -n "${RELEASE_COMMIT_TRAILER:-}" ]] && CASK_MESSAGE="$CASK_MESSAGE"$'\n\n'"$RELEASE_COMMIT_TRAILER"
  git -C "$TAP_DIR" commit -q -m "$CASK_MESSAGE" -- Casks/omadadock.rb
  git -C "$TAP_DIR" push -q
  echo "Updated Homebrew cask: brew upgrade --cask omadadock"
else
  echo "Homebrew tap not found at $TAP_DIR; cask not updated (version $VERSION, sha256 $SHA)"
fi
