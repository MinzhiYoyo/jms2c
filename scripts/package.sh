#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-v1.0.0}"
OUT_DIR="${2:-$ROOT/Release}"
mkdir -p "$OUT_DIR"

if ! command -v go >/dev/null 2>&1; then
  echo "go is required" >&2
  exit 1
fi

TARGETS=(
  "windows amd64 .exe"
  "linux amd64 "
  "linux arm64 "
)

SUM_FILE="$OUT_DIR/SHA256SUMS.txt"
: > "$SUM_FILE"

for target in "${TARGETS[@]}"; do
  read -r GOOS GOARCH EXT <<< "$target"
  NAME="jms2c-$VERSION-$GOOS-$GOARCH"
  DIR="$OUT_DIR/$NAME"
  rm -rf "$DIR"
  mkdir -p "$DIR"

  echo "== build $GOOS/$GOARCH =="
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath \
    -ldflags "-s -w -X main.appVersion=$VERSION" -o "$DIR/jms2c$EXT" "$ROOT"

  cp "$ROOT/README.md" "$ROOT/LICENSE" "$ROOT/config.yaml" "$DIR/"
  cp -R "$ROOT/packaging" "$DIR/"

  ARCHIVE="$OUT_DIR/$NAME.tar.gz"
  tar -czf "$ARCHIVE" -C "$DIR" .
  if command -v sha256sum >/dev/null 2>&1; then
    HASH="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
  else
    HASH="$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')"
  fi
  printf '%s  %s\n' "$HASH" "$NAME.tar.gz" >> "$SUM_FILE"
  echo "   $ARCHIVE"
done

echo
echo "Packages: $OUT_DIR"
echo "Checksums: $SUM_FILE"