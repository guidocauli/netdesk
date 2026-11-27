#!/usr/bin/env bash
# NetDesk - Guido Cauli <guido.cauli@gmail.com>
# Controlla i binari compilati con il database delle vulnerabilità di Go e
# stampa un avviso per ogni modulo da aggiornare (versione, correzione,
# identificativi). Con --strict esce con errore se un modulo vulnerabile ha
# codice usato dai programmi. Usato da build_all.sh.
#
# Uso: tools/vulncheck.sh [--strict] [--db URL] NETDESK BINARIO...
#   NETDESK  il netdesk eseguibile su questa macchina, che fa il controllo
#   --db     database di Go (https:// o file:///cartella per le build offline)
set -uo pipefail

strict=0
db=()
while [ $# -gt 0 ]; do
  case "$1" in
    --strict) strict=1; shift ;;
    --db) db=(--db "$2"); shift 2 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) break ;;
  esac
done
[ $# -ge 2 ] || { echo "uso: $0 [--strict] [--db URL] NETDESK BINARIO..." >&2; exit 2; }
nd=$1; shift

out=$("$nd" vulns self --summary "${db[@]}" "$@" 2>&1)
rc=$?

bin="" warnings=0 used=0
while IFS= read -r line; do
  case "$line" in
    "  "*)
      warnings=$((warnings + 1))
      case "$line" in *"codice usato"*) used=$((used + 1)) ;; esac
      echo "    attenzione: $bin: ${line#  }"
      ;;
    *": nessuna vulnerabilità nota") ;;
    *"):") bin=${line%% (*} ;;
  esac
done <<<"$out"

if [ $warnings -eq 0 ]; then
  if [ $rc -ne 0 ]; then
    # Il controllo non è partito (rete, database): non blocca la build.
    echo "    attenzione: controllo delle vulnerabilità non eseguito: ${out##*$'\n'}"
  else
    echo "    nessuna vulnerabilità nota"
  fi
  exit 0
fi
if [ $used -gt 0 ] && [ $strict -eq 1 ]; then
  echo "errore (--strict-vulns): moduli vulnerabili con codice usato: $used; aggiornare Go o le dipendenze e ricompilare" >&2
  exit 1
fi
echo "    $warnings moduli da aggiornare ($used con codice usato): la build prosegue (--strict-vulns per fermarla)"
exit 0
