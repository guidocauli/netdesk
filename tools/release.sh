#!/usr/bin/env bash
# NetDesk - Guido Cauli <guido.cauli@gmail.com>
# Prepara una release in dist/release/netdesk-VERSIONE/:
#   - installer (build_installers.sh, con --strict-vulns: si ferma se i binari
#     contengono vulnerabilità note nel codice usato)
#   - un archivio dei binari per piattaforma: .tar.gz per Linux (quello con
#     install.sh) e macOS, .zip per Windows (netdesk, netdesk-gui dove
#     compilata, README, icona)
#   - i sorgenti, le note di rilascio (docs/release/VERSIONE.md) e SHA256SUMS
# Uso: tools/release.sh   (NETDESK_SKIP_BUILD=1 usa dist/ com'è)
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=$(sed -n 's/^\s*Version = "\(.*\)"/\1/p' internal/version/version.go)
notes="docs/release/$VERSION.md"
[ -f "$notes" ] || { echo "mancano le note di rilascio $notes" >&2; exit 1; }
case "$VERSION" in *-*) echo "attenzione: $VERSION è una versione di sviluppo" ;; esac

./build_installers.sh --strict-vulns

REL="dist/release/netdesk-$VERSION"
rm -rf "$REL"
mkdir -p "$REL"
cp dist/installers/*.deb dist/installers/*.rpm dist/installers/*.exe "$REL/" 2>/dev/null || true

# Binari per piattaforma. Per Linux, dove c'è, l'archivio di build_installers.sh
# (binari, install.sh, voce di menu, icone, servizi) li contiene già.
for d in dist/netdesk-*-*/; do
  d=${d%/}
  plat=${d#dist/netdesk-}
  name="netdesk-$VERSION-$plat"
  if [ -f "dist/installers/$name.tar.gz" ]; then
    cp "dist/installers/$name.tar.gz" "$REL/"
    continue
  fi
  stage="dist/release/stage/$name"
  rm -rf "$stage"
  mkdir -p "$stage"
  cp -p "$d"/* "$stage/"
  cp packaging/linux/netdesk.service packaging/linux/netdesk-vulns.service packaging/linux/netdesk-vulns.timer "$stage/" 2>/dev/null || true
  case "$plat" in
    windows-*)
      rm -f "$stage"/netdesk*.service "$stage"/netdesk*.timer
      (cd dist/release/stage && zip -qr9 "../netdesk-$VERSION/$name.zip" "$name") ;;
    darwin-*)
      rm -f "$stage"/netdesk*.service "$stage"/netdesk*.timer
      tar -C dist/release/stage -czf "$REL/$name.tar.gz" "$name" ;;
    *)
      tar -C dist/release/stage -czf "$REL/$name.tar.gz" "$name" ;;
  esac
done
rm -rf dist/release/stage

# Sorgenti (senza database, dipendenze di node, risorse generate).
tar -C .. --exclude='*.db' --exclude='*.db-*' --exclude=node_modules --exclude=dist --exclude='*.syso' \
  -czf "$REL/netdesk-$VERSION-src.tar.gz" "$(basename "$PWD")"

cp "$notes" "$REL/NOTE-DI-RILASCIO.md"
(cd "$REL" && sha256sum -- *.deb *.rpm *.exe *.tar.gz *.zip NOTE-DI-RILASCIO.md 2>/dev/null > SHA256SUMS)
echo
echo "NetDesk $VERSION: release in $REL/"
ls -l "$REL"
