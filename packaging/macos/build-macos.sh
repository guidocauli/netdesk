#!/bin/sh
# NetDesk - Guido Cauli <guido.cauli@gmail.com>
# Costruisce NetDesk.app (universale: Intel e Apple silicon) e il DMG.
# Va eseguito su un Mac con Go e gli strumenti da riga di comando di Xcode
# (xcode-select --install): la GUI usa OpenGL tramite cgo.
#
#   packaging/macos/build-macos.sh        → dist/installers/NetDesk-VERSIONE.dmg
#
# Report bugs to: Guido Cauli <guido.cauli@gmail.com>
set -eu
cd "$(dirname "$0")/../.."
[ "$(uname -s)" = Darwin ] || { echo "build-macos.sh va eseguito su macOS" >&2; exit 1; }

VERSION=$(sed -n 's/^[[:space:]]*Version = "\(.*\)"/\1/p' internal/version/version.go)
VERSION3=$(echo "$VERSION" | sed 's/[^0-9.].*//')
OUT=dist/installers
WORK=dist/macos
rm -rf "$WORK"
mkdir -p "$OUT" "$WORK"

for arch in amd64 arm64; do
  echo "==> darwin/$arch"
  CGO_ENABLED=1 GOOS=darwin GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$WORK/netdesk-gui-$arch" ./cmd/netdesk-gui
  CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$WORK/netdesk-$arch" ./cmd/netdesk
done

APP="$WORK/NetDesk.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
lipo -create -output "$APP/Contents/MacOS/netdesk-gui" "$WORK/netdesk-gui-amd64" "$WORK/netdesk-gui-arm64"
lipo -create -output "$APP/Contents/MacOS/netdesk" "$WORK/netdesk-amd64" "$WORK/netdesk-arm64"
sed -e "s/@VERSION@/$VERSION/" -e "s/@VERSION3@/$VERSION3/" packaging/macos/Info.plist.in > "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist"
cp packaging/macos/netdesk.icns "$APP/Contents/Resources/netdesk.icns"
cp README.md "$APP/Contents/Resources/README.md"
printf 'APPL????' > "$APP/Contents/PkgInfo"
# Firma ad hoc: senza firma Apple silicon non avvia i binari. Per la
# distribuzione fuori da questo Mac serve una firma Developer ID e la notarizzazione.
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"

STAGE="$WORK/dmg"
mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
DMG="$OUT/NetDesk-$VERSION.dmg"
rm -f "$DMG"
hdiutil create -volname "NetDesk $VERSION" -srcfolder "$STAGE" -ov -format UDZO "$DMG"
echo "$DMG"
