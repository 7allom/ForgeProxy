#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:?Usage: build-deb.sh <version> <binary> <output.deb>}"
BINARY="${2:?Usage: build-deb.sh <version> <binary> <output.deb>}"
OUT_DEB="${3:?Usage: build-deb.sh <version> <binary> <output.deb>}"

VERSION="${VERSION#v}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

PKG="$STAGE/forgeproxy"
mkdir -p \
  "$PKG/DEBIAN" \
  "$PKG/usr/bin" \
  "$PKG/usr/share/applications" \
  "$PKG/usr/share/mime/packages" \
  "$PKG/usr/share/icons/hicolor"

install -m 0755 "$BINARY" "$PKG/usr/bin/forgeproxy"
install -m 0644 "$ROOT/packaging/linux/forgeproxy.desktop" "$PKG/usr/share/applications/forgeproxy.desktop"
install -m 0644 "$ROOT/packaging/linux/forgeproxy.xml" "$PKG/usr/share/mime/packages/forgeproxy.xml"

python3 "$ROOT/packaging/generate-icons.py" \
  --source "$ROOT/assets/logo.png" \
  --hicolor-dir "$PKG/usr/share/icons/hicolor"

for size in 16 32 48 64 128 256 512; do
  src="$PKG/usr/share/icons/hicolor/${size}x${size}/apps/forgeproxy.png"
  mime_dir="$PKG/usr/share/icons/hicolor/${size}x${size}/mimetypes"
  mkdir -p "$mime_dir"
  cp "$src" "$mime_dir/application-x-forgeproxy-project.png"
done

INSTALLED_SIZE="$(du -sk "$PKG/usr" | awk '{print $1}')"

cat > "$PKG/DEBIAN/control" <<EOF
Package: forgeproxy
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: amd64
Installed-Size: ${INSTALLED_SIZE}
Maintainer: ForgeProxy Contributors <noreply@github.com>
Depends: libc6, libgcc-s1, libxcb1, libxcb-render0, libxcb-shape0, libxcb-xfixes0, libxkbcommon0
Description: Intercepting HTTP/HTTPS/H2/WebSocket proxy and web-testing workbench
 ForgeProxy is a cross-platform desktop and headless CLI web-testing workbench.
EOF

cat > "$PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-mime-database >/dev/null 2>&1; then
  update-mime-database /usr/share/mime || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "$PKG/DEBIAN/postinst"

cat > "$PKG/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-mime-database >/dev/null 2>&1; then
  update-mime-database /usr/share/mime || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "$PKG/DEBIAN/postrm"

mkdir -p "$(dirname "$OUT_DEB")"
dpkg-deb --build --root-owner-group "$PKG" "$OUT_DEB"
