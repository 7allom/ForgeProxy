#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:?Usage: build-dmg.sh <version> <binary> <output.dmg>}"
BINARY="${2:?Usage: build-dmg.sh <version> <binary> <output.dmg>}"
OUT_DMG="${3:?Usage: build-dmg.sh <version> <binary> <output.dmg>}"

VERSION="${VERSION#v}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

APP="$STAGE/ForgeProxy.app"
ICONSET="$STAGE/ForgeProxy.iconset"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

install -m 0755 "$BINARY" "$APP/Contents/MacOS/forgeproxy"

sed "s/@VERSION@/${VERSION}/g" "$ROOT/packaging/macos/Info.plist.in" > "$APP/Contents/Info.plist"

python3 "$ROOT/packaging/generate-icons.py" \
  --source "$ROOT/assets/logo.png" \
  --iconset-dir "$ICONSET"
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/ForgeProxy.icns"

ln -s /Applications "$STAGE/Applications"
mkdir -p "$(dirname "$OUT_DMG")"

hdiutil create \
  -volname "ForgeProxy" \
  -srcfolder "$STAGE" \
  -ov \
  -format UDZO \
  "$OUT_DMG"
