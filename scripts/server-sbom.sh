#!/bin/sh
# Secupipe: Paketliste dieses Servers als SBOM (CycloneDX) erzeugen und hochladen.
# Braucht nur dpkg oder apk und curl; keine weiteren Werkzeuge.
#
#   SECUPIPE_TOKEN=sp_…  secupipe-server-sbom            hochladen (laufende SBOM, wird jedes Mal ersetzt)
#   secupipe-server-sbom --print                         nur ausgeben
#
# Umgebung: SECUPIPE_TOKEN (Pipeline-Token), SECUPIPE_API (Standard https://api.secupipe.com),
#           SECUPIPE_ASSET (Name in Secupipe, Standard: Hostname)
set -eu

API=${SECUPIPE_API:-https://api.secupipe.com}
ASSET=${SECUPIPE_ASSET:-$(hostname -f 2>/dev/null || hostname)}
ID=linux; VERSION_ID=""
[ -r /etc/os-release ] && . /etc/os-release
DISTRO="$ID${VERSION_ID:+-$VERSION_ID}"
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT

# Zeilen: Name<TAB>Version<TAB>Architektur<TAB>Quellpaket<TAB>Quellversion<TAB>Lizenz
if command -v dpkg-query >/dev/null 2>&1; then
  TYP=deb
  LISTE=$(dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n' | awk -F'\t' '$1 ~ /^ii/ {print $2"\t"$3"\t"$4"\t"$5"\t"$6}')
  # Lizenzen: dpkg kennt keine. Sie stehen je Paket in /usr/share/doc/<paket>/copyright; ausgewertet werden die
  # maschinenlesbaren Dateien (Zeilen »License: Kurzname«). Bei Fließtext bleibt die Angabe leer.
  LIZENZEN=$(mktemp)
  for f in /usr/share/doc/*/copyright; do
    [ -f "$f" ] && printf '%s\n' "$f"
  done | xargs -r awk '
    FNR == 1 { if (pkg != "" && liz != "") print pkg "\t" liz; n = split(FILENAME, t, "/"); pkg = t[n-1]; liz = ""; anz = 0; delete seen }
    /^License:[ \t]*[^ \t]/ {
      l = $0; sub(/^License:[ \t]*/, "", l); sub(/[ \t\r]+$/, "", l)
      if (length(l) > 60 || l in seen || anz >= 6) next
      seen[l] = 1; anz++; liz = (liz == "" ? l : liz ", " l)
    }
    END { if (pkg != "" && liz != "") print pkg "\t" liz }' > "$LIZENZEN" 2>/dev/null || true
  LISTE=$(printf '%s\n' "$LISTE" | awk -F'\t' -v OFS='\t' 'NR == FNR { liz[$1] = $2; next } { print $1, $2, $3, $4, $5, liz[$1] }' "$LIZENZEN" -)
  rm -f "$LIZENZEN"
elif command -v apk >/dev/null 2>&1; then
  TYP=apk
  # »nginx-1.24.0-r6 x86_64 {nginx} (BSD-2-Clause) [installed]«
  LISTE=$(apk list --installed 2>/dev/null | sed -n 's/^\(.*\)-\([^-]*-r[0-9]*\) \([^ ]*\) {\([^}]*\)} (\(.*\)) \[.*/\1\t\2\t\3\t\4\t\t\5/p')
else
  echo "Weder dpkg noch apk gefunden: dieses System wird noch nicht unterstützt." >&2
  exit 1
fi

# laufender Kernel: nur seine Pakete zählen beim Abgleich; Secupipe warnt, wenn ein neuerer installiert ist, aber nicht läuft
KERNEL=$(uname -r 2>/dev/null || true)

printf '%s\n' "$LISTE" | awk -F'\t' -v typ="$TYP" -v id="$ID" -v distro="$DISTRO" -v asset="$ASSET" -v osver="$VERSION_ID" -v kernel="$KERNEL" '
  function esc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); return s }
  function enc(s) { gsub(/%/, "%25", s); gsub(/\+/, "%2B", s); gsub(/@/, "%40", s); gsub(/ /, "%20", s); gsub(/&/, "%26", s); gsub(/\?/, "%3F", s); gsub(/#/, "%23", s); return s }
  BEGIN {
    printf "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":1,"
    printf "\"metadata\":{\"tools\":{\"components\":[{\"type\":\"application\",\"name\":\"secupipe-server-sbom\",\"version\":\"1\"}]},"
    printf "\"properties\":[{\"name\":\"secupipe:kernel\",\"value\":\"%s\"}],", esc(kernel)
    printf "\"component\":{\"type\":\"device\",\"name\":\"%s\"}},", esc(asset)
    printf "\"components\":[{\"type\":\"operating-system\",\"name\":\"%s\",\"version\":\"%s\"}", esc(id), esc(osver)
  }
  NF >= 2 && $1 != "" {
    purl = "pkg:" typ "/" id "/" enc($1) "@" enc($2) "?arch=" enc($3) "&distro=" enc(distro)
    if ($4 != "") { up = $4; if ($5 != "") up = up "@" $5; purl = purl "&upstream=" enc(up) }
    printf ",{\"type\":\"library\",\"name\":\"%s\",\"version\":\"%s\",\"purl\":\"%s\"", esc($1), esc($2), esc(purl)
    if ($6 != "") printf ",\"licenses\":[{\"license\":{\"name\":\"%s\"}}]", esc($6)
    printf "}"
  }
  END { printf "]}\n" }' > "$OUT"

if [ "${1:-}" = "--print" ]; then
  cat "$OUT"
  exit 0
fi
[ -n "${SECUPIPE_TOKEN:-}" ] || { echo "SECUPIPE_TOKEN fehlt (Pipeline-Token aus Secupipe)." >&2; exit 1; }
ASSET_Q=$(printf '%s' "$ASSET" | sed 's/%/%25/g; s/ /%20/g; s/&/%26/g; s/?/%3F/g; s/#/%23/g; s/+/%2B/g')
RESP=$(mktemp)
trap 'rm -f "$OUT" "$RESP"' EXIT
CODE=$(curl -sS --retry 2 --max-time 120 -o "$RESP" -w '%{http_code}' -X POST "$API/v1/ci/sboms?asset=$ASSET_Q&laufend=1&pipeline=Server" \
  -H "Authorization: Bearer $SECUPIPE_TOKEN" -H "Content-Type: application/json" -H "Expect:" --data-binary @"$OUT") || CODE=000
case "$CODE" in
  2??) cat "$RESP"; echo ;;
  *) echo "Upload fehlgeschlagen: HTTP $CODE ($(wc -c < "$OUT") Bytes an $API)" >&2; head -c 400 "$RESP" >&2; echo >&2; exit 1 ;;
esac
