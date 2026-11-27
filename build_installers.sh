#!/usr/bin/env bash
# NetDesk - Guido Cauli <guido.cauli@gmail.com>
# Costruisce i programmi di installazione in dist/installers/:
#   - Linux: pacchetto .deb, pacchetto .rpm, archivio .tar.gz con install.sh
#     (voce di menu .desktop, icone in tutte le misure, servizio systemd)
#   - Windows: setup NSIS (icona e versione incorporate negli eseguibili)
#   - macOS: va costruito su un Mac con packaging/macos/build-macos.sh
# Prima compila tutto con build_all.sh (NETDESK_SKIP_BUILD=1 usa dist/ com'è);
# --strict-vulns passa a build_all.sh: ferma tutto se i binari contengono
# vulnerabilità note nel codice usato (altrimenti sono solo avvisi).
# Servono: dpkg-deb, rpmbuild, makensis; quelli mancanti fanno saltare il
# loro formato con un avviso. go-winres (icona e versione degli .exe) se non
# è installato viene preso con go run.
#
# Report bugs to: Guido Cauli <guido.cauli@gmail.com>
set -euo pipefail
cd "$(dirname "$0")"

VERSION=$(sed -n 's/^\s*Version = "\(.*\)"/\1/p' internal/version/version.go)
VNUM=$(echo "$VERSION" | sed 's/[^0-9.].*//')          # 0.5.0
VPRE=$(echo "$VERSION" | sed -n 's/^[0-9.]*-\(.*\)/\1/p') # dev
DEBVER="$VNUM${VPRE:+~$VPRE}"                             # 0.5.0~dev: precede 0.5.0
RPMREL="${VPRE:+0.$VPRE}"; RPMREL="${RPMREL:-1}"         # 0.dev oppure 1
VERSION4="$VNUM.0"
OUT=dist/installers
MAINTAINER="Guido Cauli <guido.cauli@gmail.com>"
skipped=()

have() { command -v "$1" >/dev/null 2>&1; }

# 1. Risorse Windows (icona, versione, manifest) e compilazione.
# go-winres: quello installato (o $WINRES); se manca, la versione fissata qui
# viene scaricata e compilata da go run (serve la rete la prima volta, poi
# resta nella cache dei moduli). NETDESK_NO_WINRES=1 la salta.
WINRES_VERSION=v0.3.3
WINRES=${WINRES:-$(command -v go-winres || echo "$HOME/go/bin/go-winres")}
winres() {
  if [ -x "$WINRES" ]; then
    "$WINRES" "$@"
  else
    go run "github.com/tc-hib/go-winres@$WINRES_VERSION" "$@"
  fi
}
syso=()
cleanup() { rm -f "${syso[@]}" 2>/dev/null || true; }
trap cleanup EXIT
if [ "${NETDESK_SKIP_BUILD:-}" != 1 ]; then
  if [ "${NETDESK_NO_WINRES:-}" = 1 ]; then
    echo "attenzione: NETDESK_NO_WINRES=1, gli eseguibili Windows non avranno icona e versione"
  elif ! winres help >/dev/null 2>&1; then
    echo "attenzione: go-winres non disponibile (né installato né scaricabile con go run:" \
      "go install github.com/tc-hib/go-winres@$WINRES_VERSION), gli eseguibili Windows non avranno icona e versione"
  else
    [ -x "$WINRES" ] || echo "go-winres non installato: uso go run github.com/tc-hib/go-winres@$WINRES_VERSION"
    for c in netdesk netdesk-gui; do
      manifest=cli; desc="NetDesk - riga di comando"
      [ "$c" = netdesk-gui ] && manifest=gui && desc="NetDesk"
      syso+=("cmd/$c/rsrc_windows_amd64.syso" "cmd/$c/rsrc_windows_arm64.syso")
      winres simply --arch amd64,arm64 --icon assets/icon/netdesk-256.png --manifest "$manifest" \
        --product-name NetDesk --product-version "$VERSION4" --file-version "$VERSION4" \
        --file-description "$desc" --copyright "$MAINTAINER" --original-filename "$c.exe" \
        --out "cmd/$c/rsrc"
    done
  fi
  ./build_all.sh "$@"
  cleanup
fi
[ -d dist ] || { echo "manca dist/: eseguire build_all.sh" >&2; exit 1; }
rm -rf "$OUT"
mkdir -p "$OUT"
WORK=$(mktemp -d)
trap 'cleanup; rm -rf "$WORK"' EXIT

# Albero dei file comune ai pacchetti Linux, sotto $1 con binari da $2.
stage_linux() {
  local root=$1 bin=$2
  install -D -m 0755 "$bin/netdesk" "$root/usr/bin/netdesk"
  install -D -m 0755 "$bin/netdesk-gui" "$root/usr/bin/netdesk-gui"
  install -D -m 0644 packaging/linux/io.netdesk.gui.desktop "$root/usr/share/applications/io.netdesk.gui.desktop"
  local d size
  for d in packaging/icons/hicolor/*/apps; do
    size=$(basename "$(dirname "$d")")
    install -D -m 0644 "$d"/netdesk.* -t "$root/usr/share/icons/hicolor/$size/apps/"
  done
  install -D -m 0644 README.md "$root/usr/share/doc/netdesk/README.md"
  local m
  for m in packaging/man/*.1; do
    install -d "$root/usr/share/man/man1"
    gzip -9n -c "$m" > "$root/usr/share/man/man1/$(basename "$m").gz"
  done
  install -D -m 0644 internal/web/static/LICENSE-cytoscape "$root/usr/share/doc/netdesk/LICENSE-cytoscape"
  local u
  for u in netdesk.service netdesk-vulns.service netdesk-vulns.timer; do
    sed "s|@BINDIR@|/usr/bin|" "packaging/linux/$u" > "$WORK/$u"
    install -D -m 0644 "$WORK/$u" "$root/usr/lib/systemd/system/$u"
  done
}

# Librerie che la GUI carica a runtime (dlopen, quindi assenti dalle
# dipendenze ELF): X11 o Wayland secondo la sessione, ed EGL.
RUNTIME_LIBS="libX11.so.6 libX11-xcb.so.1 libXcursor.so.1 libXext.so.6 libXi.so.6 libXinerama.so.1
  libXrandr.so.2 libXrender.so.1 libXxf86vm.so.1 libxkbcommon.so.0 libwayland-cursor.so.0
  libwayland-egl.so.1 libEGL.so.1"

# Dipendenze del .deb: librerie collegate a netdesk-gui più quelle caricate a runtime.
deb_depends() {
  local bin=$1 libs pkgs=()
  libs="$(readelf -d "$bin" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p') $RUNTIME_LIBS"
  for l in $libs; do
    p=$(dpkg -S "*/$l" 2>/dev/null | head -1 | cut -d: -f1)
    if [ -n "$p" ]; then
      pkgs+=("$p")
    else
      echo "attenzione: $l non è installata qui, manca dalle dipendenze del .deb" >&2
    fi
  done
  printf '%s\n' "${pkgs[@]}" | sort -u | paste -sd, - | sed 's/,/, /g'
}

build_deb() {
  local arch=$1 bin=$2 debarch=$1 root="$WORK/deb-$1"
  [ "$arch" = amd64 ] || [ "$arch" = arm64 ] || return 0
  stage_linux "$root" "$bin"
  install -d "$root/DEBIAN"
  local deps; deps=$(deb_depends "$bin/netdesk-gui")
  local size; size=$(du -sk "$root" | cut -f1)
  cat > "$root/DEBIAN/control" <<EOF
Package: netdesk
Version: $DEBVER
Architecture: $debarch
Maintainer: $MAINTAINER
Installed-Size: $size
Depends: adduser, $deps
Section: net
Priority: optional
Description: mappatura e inventario della rete
 NetDesk costruisce una mappa completa della rete da Proxmox, vSphere, nmap,
 DNS, LDAP, SNMP, Arista, DHCP e OPNsense, riconcilia le sorgenti, segnala le
 incongruenze e registra le azioni di gestione. Contiene netdesk (riga di
 comando, REST API, interfaccia web) e netdesk-gui (interfaccia grafica).
EOF
  cat > "$root/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  if ! getent passwd netdesk >/dev/null; then
    adduser --system --group --home /var/lib/netdesk --no-create-home --quiet netdesk
  fi
  install -d -m 0750 -o netdesk -g netdesk /etc/netdesk
  install -d -m 0700 -o netdesk -g netdesk /var/lib/netdesk
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF
  cat > "$root/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  deb-systemd-invoke stop netdesk.service netdesk-vulns.timer netdesk-vulns.service >/dev/null 2>&1 || true
fi
exit 0
EOF
  cat > "$root/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] && command -v deb-systemd-helper >/dev/null 2>&1; then
  deb-systemd-helper disable netdesk.service netdesk-vulns.timer >/dev/null 2>&1 || true
fi
if [ -d /run/systemd/system ]; then
  systemctl --system daemon-reload >/dev/null 2>&1 || true
fi
# Configurazione (/etc/netdesk) e dati (/var/lib/netdesk) restano anche con
# --purge: contengono l'inventario e le credenziali, si tolgono a mano.
exit 0
EOF
  chmod 0755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm" "$root/DEBIAN/postrm"
  cat > "$root/usr/share/doc/netdesk/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: NetDesk
Upstream-Contact: $MAINTAINER

Files: *
Copyright: 2026 Guido Cauli <guido.cauli@gmail.com>
License: proprietary
 Tutti i diritti riservati.
 .
 Componenti di terze parti incorporati, con le rispettive licenze: Cytoscape.js
 (MIT, vedi LICENSE-cytoscape), Fyne (BSD-3-Clause) e le altre librerie Go
 elencate nel file go.mod dei sorgenti.
EOF
  gzip -9n -c > "$root/usr/share/doc/netdesk/changelog.gz" <<EOF
netdesk ($DEBVER) unstable; urgency=low

  * Versione $VERSION.

 -- $MAINTAINER  $(date -R)
EOF
  # La riga di comando è statica per scelta (nessun cgo: gira ovunque).
  install -d "$root/usr/share/lintian/overrides"
  echo "netdesk: statically-linked-binary [usr/bin/netdesk]" > "$root/usr/share/lintian/overrides/netdesk"
  dpkg-deb --root-owner-group -Zxz --build "$root" "$OUT/netdesk_${DEBVER}_${debarch}.deb" >/dev/null
  echo "    $OUT/netdesk_${DEBVER}_${debarch}.deb"
}

build_rpm() {
  local arch=$1 bin=$2 rpmarch
  case $arch in amd64) rpmarch=x86_64 ;; arm64) rpmarch=aarch64 ;; *) return 0 ;; esac
  local top="$WORK/rpm-$arch" root="$WORK/rpmroot-$arch"
  stage_linux "$root" "$bin"
  mkdir -p "$top"/{SPECS,RPMS,BUILD,BUILDROOT,SOURCES}
  cat > "$top/SPECS/netdesk.spec" <<EOF
Name:           netdesk
Version:        $VNUM
Release:        $RPMREL
Summary:        Mappatura e inventario della rete
License:        Proprietary
Packager:       $MAINTAINER
Requires(pre):  shadow-utils
$(for l in $RUNTIME_LIBS; do echo "Requires:       $l()(64bit)"; done)
%define _build_id_links none
%define __strip /bin/true
%description
NetDesk costruisce una mappa completa della rete da Proxmox, vSphere, nmap,
DNS, LDAP, SNMP, Arista, DHCP e OPNsense, riconcilia le sorgenti, segnala le
incongruenze e registra le azioni di gestione. Contiene netdesk (riga di
comando, REST API, interfaccia web) e netdesk-gui (interfaccia grafica).

%install
cp -a $root/. %{buildroot}/

%pre
getent group netdesk >/dev/null || groupadd -r netdesk
getent passwd netdesk >/dev/null || useradd -r -g netdesk -d /var/lib/netdesk -s /sbin/nologin -c NetDesk netdesk
exit 0

%post
install -d -m 0750 -o netdesk -g netdesk /etc/netdesk
install -d -m 0700 -o netdesk -g netdesk /var/lib/netdesk
if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || :; fi

%preun
if [ \$1 -eq 0 ] && [ -d /run/systemd/system ]; then systemctl disable --now netdesk.service netdesk-vulns.timer >/dev/null 2>&1 || :; fi

%postun
if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || :; fi

%files
/usr/bin/netdesk
/usr/bin/netdesk-gui
/usr/share/applications/io.netdesk.gui.desktop
/usr/share/icons/hicolor/*/apps/netdesk.*
/usr/lib/systemd/system/netdesk.service
/usr/lib/systemd/system/netdesk-vulns.service
/usr/lib/systemd/system/netdesk-vulns.timer
/usr/share/man/man1/netdesk.1.gz
/usr/share/man/man1/netdesk-gui.1.gz
%doc /usr/share/doc/netdesk/README.md
%doc /usr/share/doc/netdesk/LICENSE-cytoscape
EOF
  # Architettura dalla --target (non BuildArch): così rpmbuild su x86_64
  # impacchetta anche i binari aarch64 già compilati.
  rpmbuild --quiet --define "_topdir $top" --target "$rpmarch-linux" -bb "$top/SPECS/netdesk.spec" >/dev/null
  cp "$top"/RPMS/*/netdesk-*.rpm "$OUT/"
  echo "    $OUT/$(basename "$top"/RPMS/*/netdesk-*.rpm)"
}

build_tar() {
  local arch=$1 bin=$2 name="netdesk-$VERSION-linux-$1"
  local d="$WORK/$name"
  mkdir -p "$d"
  install -m 0755 "$bin/netdesk" "$bin/netdesk-gui" packaging/linux/install.sh "$d/"
  install -m 0644 packaging/linux/io.netdesk.gui.desktop packaging/linux/netdesk.service packaging/linux/netdesk-vulns.service \
    packaging/linux/netdesk-vulns.timer README.md "$d/"
  cp -r packaging/icons "$d/icons"
  tar -C "$WORK" --owner=0 --group=0 -czf "$OUT/$name.tar.gz" "$name"
  echo "    $OUT/$name.tar.gz"
}

for arch in amd64 arm64; do
  bin="dist/netdesk-linux-$arch"
  if [ ! -x "$bin/netdesk-gui" ]; then
    skipped+=("linux/$arch (manca netdesk-gui: compilarla su quella piattaforma)")
    continue
  fi
  echo "==> linux/$arch"
  if have dpkg-deb; then build_deb "$arch" "$bin"; else skipped+=("deb (manca dpkg-deb)"); fi
  if have rpmbuild; then build_rpm "$arch" "$bin"; else skipped+=("rpm (manca rpmbuild)"); fi
  build_tar "$arch" "$bin"
done

# Windows.
for arch in amd64; do
  bin="dist/netdesk-windows-$arch"
  if [ ! -f "$bin/netdesk-gui.exe" ]; then
    skipped+=("windows/$arch (manca netdesk-gui.exe)")
    continue
  fi
  if ! have makensis; then
    skipped+=("windows (manca makensis)")
    continue
  fi
  echo "==> windows/$arch"
  out="$PWD/$OUT/netdesk-$VERSION-setup-x64.exe"
  makensis -V2 -DVERSION="$VERSION" -DVERSION4="$VERSION4" -DSRCDIR="$PWD/$bin" -DOUTFILE="$out" packaging/windows/netdesk.nsi
  echo "    $OUT/$(basename "$out")"
done

skipped+=("macOS: eseguire packaging/macos/build-macos.sh su un Mac")
(cd "$OUT" && sha256sum ./* > SHA256SUMS)
echo "NetDesk $VERSION: programmi di installazione in $OUT/"
for s in "${skipped[@]}"; do echo "  saltato: $s"; done
