#!/usr/bin/env sh
# Zero-dependency SHA-256-verified installer for interlinked (Linux & macOS).
# Usage:
#   curl -fsSL -o install.sh https://raw.githubusercontent.com/SamKeightley/interlinked/main/scripts/install.sh
#   sh install.sh [--from-source] [--version <tag>]

set -eu

REPO="${INTERLINKED_REPO:-SamKeightley/interlinked}"
VERSION="${INTERLINKED_VERSION:-}"
INSTALL_ROOT="${INTERLINKED_HOME:-$HOME/.interlinked}"
BIN_DIR="$INSTALL_ROOT/bin"
FROM_SOURCE=0

usage() {
  cat <<'EOF'
interlinked installer (Linux & macOS)

OPTIONS:
  --from-source       Build and install from Git source via Cargo instead of downloading a release binary
  --version <tag>     Install a specific release tag (e.g. v21.1.0); defaults to latest
  -h, --help          Show this help text

ENVIRONMENT:
  INTERLINKED_VERSION Release tag override (same as --version)
  INTERLINKED_HOME    Install root directory (default: ~/.interlinked)
  INTERLINKED_REPO    GitHub owner/repo slug (default: SamKeightley/interlinked)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    --version)
      if [ "$#" -lt 2 ]; then
        echo "error: missing value for --version" >&2
        exit 2
      fi
      VERSION="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1' (run with --help)" >&2
      exit 2
      ;;
  esac
done

normalize_tag() {
  raw="$1"
  case "$raw" in
    "") echo "" ;;
    v*) echo "$raw" ;;
    *)  echo "v$raw" ;;
  esac
}

TAG="$(normalize_tag "$VERSION")"

print_path_hint() {
  case ":${PATH:-}:" in
    *":$BIN_DIR:"*) ;;
    *)
      echo ""
      echo "Add $BIN_DIR to your PATH:"
      echo "  export PATH=\"$BIN_DIR:\$PATH\""
      ;;
  esac
}

install_from_source() {
  if ! command -v cargo >/dev/null 2>&1; then
    echo "error: 'cargo' is required to build interlinked from source (https://rustup.rs)" >&2
    exit 1
  fi
  git_url="https://github.com/$REPO.git"
  echo "Building interlinked from source ($git_url) into $BIN_DIR..."
  mkdir -p "$INSTALL_ROOT"
  if [ -n "$TAG" ]; then
    cargo install --locked --git "$git_url" --tag "$TAG" --root "$INSTALL_ROOT" --force interlinked-cli
  else
    cargo install --locked --git "$git_url" --root "$INSTALL_ROOT" --force interlinked-cli
  fi
  echo "Installed $BIN_DIR/interlinked"
  print_path_hint
}

if [ "$FROM_SOURCE" -eq 1 ]; then
  install_from_source
  exit 0
fi

detect_asset() {
  os="$(uname -s 2>/dev/null || echo unknown)"
  arch="$(uname -m 2>/dev/null || echo unknown)"
  case "$os:$arch" in
    Linux:x86_64|Linux:amd64)
      echo "interlinked-linux-x86_64"
      ;;
    Linux:aarch64|Linux:arm64)
      echo "interlinked-linux-arm64"
      ;;
    Darwin:arm64|Darwin:aarch64)
      echo "interlinked-macos-arm64"
      ;;
    Darwin:x86_64)
      echo "interlinked-macos-x86_64"
      ;;
    *)
      echo ""
      ;;
  esac
}

download_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "error: neither 'curl' nor 'wget' is available" >&2
    return 1
  fi
}

compute_sha256() {
  target_file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target_file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target_file" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$target_file" | awk '{print tolower($NF)}'
  else
    echo "error: no SHA-256 tool found (sha256sum, shasum, or openssl required)" >&2
    return 1
  fi
}

ASSET="$(detect_asset)"
if [ -z "$ASSET" ]; then
  echo "No prebuilt binary target for $(uname -s 2>/dev/null)/$(uname -m 2>/dev/null); falling back to Cargo build."
  install_from_source
  exit 0
fi

if [ -n "$TAG" ]; then
  BASE_URL="https://github.com/$REPO/releases/download/$TAG"
else
  BASE_URL="https://github.com/$REPO/releases/latest/download"
fi

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t interlinked-install)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

TMP_BIN="$TMP_DIR/$ASSET"
TMP_SUMS="$TMP_DIR/SHA256SUMS.txt"

echo "Downloading $ASSET and SHA256SUMS.txt from $BASE_URL..."
if ! download_file "$BASE_URL/SHA256SUMS.txt" "$TMP_SUMS" || ! download_file "$BASE_URL/$ASSET" "$TMP_BIN"; then
  echo "Prebuilt release download unavailable at $BASE_URL; falling back to Cargo source install."
  install_from_source
  exit 0
fi

EXPECTED_HASH="$(awk -v asset="$ASSET" '
  NF >= 2 {
    file = $2
    sub(/^\*/, "", file)
    if (file == asset) {
      print tolower($1)
      exit
    }
  }
' "$TMP_SUMS")"

if [ -z "$EXPECTED_HASH" ]; then
  echo "error: '$ASSET' entry not found in SHA256SUMS.txt; refusing to install unverified binary." >&2
  exit 1
fi

ACTUAL_HASH="$(compute_sha256 "$TMP_BIN")"
if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
  echo "error: SHA-256 digest mismatch for $ASSET!" >&2
  echo "  expected: $EXPECTED_HASH" >&2
  echo "  actual:   $ACTUAL_HASH" >&2
  exit 1
fi

mkdir -p "$BIN_DIR"
chmod 0755 "$TMP_BIN"
mv "$TMP_BIN" "$BIN_DIR/interlinked"

echo "Verified SHA-256 ($ACTUAL_HASH) and installed $BIN_DIR/interlinked"
print_path_hint
