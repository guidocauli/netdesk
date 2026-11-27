#!/bin/sh
# NetDesk - Guido Cauli <guido.cauli@gmail.com>
# Installa NetDesk da questo archivio, per tutto il sistema o per l'utente.
#
#   sudo ./install.sh             in /usr/local, con il servizio systemd facoltativo
#   ./install.sh --user           in ~/.local, senza privilegi
#   ./install.sh --prefix DIR     in un'altra cartella
#   ./install.sh --uninstall      rimuove quanto installato (con le stesse opzioni)
#
# Report bugs to: Guido Cauli <guido.cauli@gmail.com>
set -eu

here=$(cd "$(dirname "$0")" && pwd)
mode=system
prefix=/usr/local
action=install
while [ $# -gt 0 ]; do
  case "$1" in
    --user) mode=user; prefix="${XDG_DATA_HOME:-$HOME/.local/share}"; prefix="${prefix%/share}" ;;
    --prefix) shift; [ $# -gt 0 ] || { echo "manca la cartella dopo --prefix" >&2; exit 2; }; prefix=$1 ;;
    --uninstall) action=uninstall ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "opzione sconosciuta: $1 (vedi --help)" >&2; exit 2 ;;
  esac
  shift
done
case "$prefix" in /*) ;; *) echo "il prefisso deve essere un percorso assoluto: $prefix" >&2; exit 2 ;; esac
if [ "$mode" = system ] && [ "$(id -u)" != 0 ] && [ "$prefix" = /usr/local ]; then
  echo "per installare in /usr/local servono i privilegi di root (oppure --user)" >&2
  exit 1
fi

manifest="$prefix/share/netdesk/install-manifest"
unit=/etc/systemd/system/netdesk.service

refresh() {
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f "$prefix/share/icons/hicolor" 2>/dev/null || true
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q "$prefix/share/applications" 2>/dev/null || true
  fi
}

if [ "$action" = uninstall ]; then
  if [ ! -f "$manifest" ]; then
    echo "NetDesk non risulta installato in $prefix" >&2
    exit 1
  fi
  if [ -f "$unit" ] && grep -q "^$unit\$" "$manifest"; then
    systemctl disable --now netdesk netdesk-vulns.timer >/dev/null 2>&1 || true
  fi
  # Solo i file elencati: niente cancellazioni fuori da ciò che è stato installato.
  while IFS= read -r f; do
    case "$f" in /*) rm -f -- "$f" ;; esac
  done < "$manifest"
  rm -f -- "$manifest"
  rmdir "$prefix/share/netdesk" "$prefix/share/doc/netdesk" 2>/dev/null || true
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  refresh
  echo "NetDesk rimosso da $prefix (configurazione e dati restano dove sono)"
  exit 0
fi

for f in netdesk netdesk-gui; do
  [ -f "$here/$f" ] || { echo "manca $f accanto a install.sh" >&2; exit 1; }
done

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
put() { # put SORGENTE DESTINAZIONE MODO
  install -D -m "$3" "$1" "$2"
  echo "$2" >> "$tmp"
}
put "$here/netdesk" "$prefix/bin/netdesk" 0755
put "$here/netdesk-gui" "$prefix/bin/netdesk-gui" 0755
put "$here/io.netdesk.gui.desktop" "$prefix/share/applications/io.netdesk.gui.desktop" 0644
for d in "$here"/icons/hicolor/*/apps; do
  size=$(basename "$(dirname "$d")")
  for i in "$d"/*; do
    put "$i" "$prefix/share/icons/hicolor/$size/apps/$(basename "$i")" 0644
  done
done
put "$here/README.md" "$prefix/share/doc/netdesk/README.md" 0644
# La voce del menu deve trovare il programma anche fuori dal PATH.
sed -i "s|^Exec=netdesk-gui|Exec=$prefix/bin/netdesk-gui|" "$prefix/share/applications/io.netdesk.gui.desktop"

if [ "$mode" = system ] && [ "$(id -u)" = 0 ] && [ -d /run/systemd/system ] && [ -f "$here/netdesk.service" ]; then
  if ! getent passwd netdesk >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/netdesk --no-create-home --shell /usr/sbin/nologin netdesk 2>/dev/null ||
      adduser --system --home /var/lib/netdesk --no-create-home --group netdesk >/dev/null
  fi
  install -d -m 0750 -o netdesk -g netdesk /etc/netdesk
  install -d -m 0700 -o netdesk -g netdesk /var/lib/netdesk
  sed "s|@BINDIR@|$prefix/bin|" "$here/netdesk.service" > "$unit"
  chmod 0644 "$unit"
  echo "$unit" >> "$tmp"
  for u in netdesk-vulns.service netdesk-vulns.timer; do
    if [ -f "$here/$u" ]; then
      sed "s|@BINDIR@|$prefix/bin|" "$here/$u" > "/etc/systemd/system/$u"
      chmod 0644 "/etc/systemd/system/$u"
      echo "/etc/systemd/system/$u" >> "$tmp"
    fi
  done
  systemctl daemon-reload >/dev/null 2>&1 || true
  svc="servizio: configurare /etc/netdesk/netdesk.yaml (utente netdesk), poi systemctl enable --now netdesk (e netdesk-vulns.timer per i CVE)"
else
  svc=""
fi

install -d "$prefix/share/netdesk"
sort -u "$tmp" > "$manifest"
refresh
echo "NetDesk installato in $prefix"
case ":$PATH:" in *":$prefix/bin:"*) ;; *) echo "aggiungere $prefix/bin al PATH per usare netdesk da terminale" ;; esac
[ -n "$svc" ] && echo "$svc"
if [ "$mode" = user ]; then
  how="--uninstall --user"
elif [ "$prefix" != /usr/local ]; then
  how="--uninstall --prefix $prefix"
else
  how="--uninstall"
fi
echo "per disinstallare: $0 $how"
