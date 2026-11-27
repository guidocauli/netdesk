#!/usr/bin/env bash
# NetDesk - Guido Cauli <guido.cauli@gmail.com>
# Compila in dist/:
#  - netdesk (CLI, API e interfaccia web) per Linux, Windows e macOS, amd64 e
#    arm64, senza cgo: il driver SQLite è in puro Go;
#  - netdesk-gui (interfaccia grafica nativa, Fyne/OpenGL, richiede cgo) per le
#    piattaforme per cui c'è un compilatore C adatto: Linux nativo, Windows
#    amd64 con mingw-w64, macOS solo compilando su un Mac.
# NETDESK_NO_GUI=1 salta la GUI.
# Alla fine i binari vengono controllati con il database delle vulnerabilità di
# Go (tools/vulncheck.sh): ogni modulo da aggiornare è un avviso, con versione,
# correzione e identificativi.
#   --strict-vulns (o NETDESK_STRICT_VULNS=1): ferma la build se un modulo
#                  vulnerabile ha codice usato dai programmi
#   NETDESK_SKIP_VULNCHECK=1: salta il controllo
#   NETDESK_GO_DB=file:///cartella: copia locale del database (build offline)
set -euo pipefail
cd "$(dirname "$0")"

STRICT_VULNS=${NETDESK_STRICT_VULNS:-0}
for a in "$@"; do
  case "$a" in
    --strict-vulns) STRICT_VULNS=1 ;;
    -h|--help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "opzione sconosciuta: $a" >&2; exit 2 ;;
  esac
done

VERSION=$(sed -n 's/^\s*Version = "\(.*\)"/\1/p' internal/version/version.go)
OUT=dist
rm -rf "$OUT"
mkdir -p "$OUT"
HOST="$(go env GOOS)/$(go env GOARCH)"

# Compilatore C per la GUI su os/arch; vuoto = non disponibile qui.
gui_cc() {
  case "$1" in
    "$HOST") command -v "${CC:-cc}" >/dev/null 2>&1 && echo "${CC:-cc}" ;;
    windows/amd64) command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 && echo x86_64-w64-mingw32-gcc ;;
    # Linux arm64 da amd64: compilatore incrociato e librerie arm64 (multiarch:
    # dpkg --add-architecture arm64; apt install gcc-aarch64-linux-gnu
    # libgl1-mesa-dev:arm64 libx11-dev:arm64 libxcursor-dev:arm64 libxrandr-dev:arm64
    # libxinerama-dev:arm64 libxi-dev:arm64 libxxf86vm-dev:arm64 libwayland-dev:arm64
    # libxkbcommon-dev:arm64).
    linux/arm64) command -v aarch64-linux-gnu-gcc >/dev/null 2>&1 && [ -e /usr/lib/aarch64-linux-gnu/libGL.so ] &&
      echo aarch64-linux-gnu-gcc ;;
  esac
  return 0
}

# La GUI Linux deve partire anche su glibc 2.34 (AlmaLinux/RHEL 9, Ubuntu
# 22.04, Debian 12): una build che ne richiede una più recente si ferma qui.
GLIBC_MAX=2.34
check_glibc() {
  # readelf legge anche gli eseguibili di altre architetture (arm64 da amd64).
  command -v readelf >/dev/null 2>&1 || { echo "    attenzione: readelf assente, glibc richiesta non verificata"; return 0; }
  local need
  need=$(readelf -W --dyn-syms "$1" | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' | sed 's/GLIBC_//' | sort -V | tail -1)
  if [ -z "$need" ]; then
    echo "errore: $1: simboli glibc non leggibili (readelf)" >&2
    exit 1
  fi
  if [ "$(printf '%s\n%s\n' "$need" "$GLIBC_MAX" | sort -V | tail -1)" != "$GLIBC_MAX" ]; then
    echo "errore: $1 richiede glibc $need, oltre $GLIBC_MAX; simboli:" >&2
    readelf -W --dyn-syms "$1" | grep -oE '[A-Za-z0-9_]+@GLIBC_[0-9.]+' | sort -u |
      while IFS=@ read -r sym ver; do
        v=${ver#GLIBC_}
        [ "$(printf '%s\n%s\n' "$v" "$GLIBC_MAX" | sort -V | tail -1)" != "$GLIBC_MAX" ] && echo "      $sym ($v)" >&2
      done
    exit 1
  fi
  echo "    glibc richiesta: $need (massimo $GLIBC_MAX)"
}

skipped=()
targets="linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64"
for t in $targets; do
  os=${t%/*}; arch=${t#*/}
  dir="$OUT/netdesk-$os-$arch"
  mkdir -p "$dir"
  ext=""; [ "$os" = windows ] && ext=".exe"
  echo "==> $os/$arch"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" \
    -o "$dir/netdesk$ext" ./cmd/netdesk
  if [ "${NETDESK_NO_GUI:-}" != 1 ]; then
    cc=$(gui_cc "$t")
    if [ -n "$cc" ]; then
      echo "    netdesk-gui ($cc)"
      ldf="-s -w"; [ "$os" = windows ] && ldf="$ldf -H=windowsgui"
      # Su Linux la GUI è un eseguibile indipendente dalla posizione (PIE).
      bm=""; [ "$os" = linux ] && bm="-buildmode=pie"
      # Su Linux il C si compila come C17: con GCC 15 (C23 predefinito) e
      # glibc 2.38+ sscanf e strtol diventerebbero __isoc23_* (glibc 2.38).
      cflags=${CGO_CFLAGS:--O2 -g}; [ "$os" = linux ] && cflags="$cflags -std=gnu17"
      CGO_CFLAGS="$cflags" CGO_ENABLED=1 CC="$cc" GOOS=$os GOARCH=$arch go build $bm -trimpath -ldflags "$ldf" \
        -o "$dir/netdesk-gui$ext" ./cmd/netdesk-gui
      if [ "$os" = linux ]; then check_glibc "$dir/netdesk-gui"; fi
    else
      skipped+=("$t")
    fi
  fi
  cp README.md "$dir/"
  cp assets/icon/netdesk.png "$dir/"
  [ "$os" = windows ] && cp assets/icon/netdesk.ico "$dir/"
done

# Vulnerabilità note di Go e delle librerie nei binari compilati.
if [ "${NETDESK_SKIP_VULNCHECK:-}" != 1 ]; then
  echo "==> controllo delle vulnerabilità note"
  shopt -s nullglob
  bins=("$OUT"/netdesk-*/netdesk "$OUT"/netdesk-*/netdesk.exe "$OUT"/netdesk-*/netdesk-gui "$OUT"/netdesk-*/netdesk-gui.exe)
  shopt -u nullglob
  opts=()
  [ "$STRICT_VULNS" = 1 ] && opts+=(--strict)
  [ -n "${NETDESK_GO_DB:-}" ] && opts+=(--db "$NETDESK_GO_DB")
  tools/vulncheck.sh "${opts[@]}" "$OUT/netdesk-$(go env GOOS)-$(go env GOARCH)/netdesk" "${bins[@]}"
fi

(cd "$OUT" && sha256sum netdesk-*/netdesk* > SHA256SUMS)
echo "NetDesk $VERSION: binari in $OUT/"
if [ ${#skipped[@]} -gt 0 ]; then
  echo "netdesk-gui non compilata per: ${skipped[*]} (serve compilarla su quella piattaforma)"
fi
