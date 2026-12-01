#!/usr/bin/env bash
#
# tools/spec-fetch/fetch-pdfs.sh — download 3GPP TS PDFs from the ETSI
# deliver mirror into specs/3gpp/.
#
# Reads TS numbers from pdf-manifest.txt (one per line, "XX.YYY" form),
# queries the ETSI directory listing to find the highest Rel-19 (or
# $REL) version dir, and pulls the PDF.
#
# Already-present files (matched by exact filename) are skipped. A
# downloaded file is rejected if it does NOT start with the PDF magic
# bytes (%PDF), guarding against accidental HTML 404 pages.
#
# Usage:
#   bash tools/spec-fetch/fetch-pdfs.sh                     # default manifest
#   bash tools/spec-fetch/fetch-pdfs.sh path/to/manifest    # custom manifest
#   REL=18 bash tools/spec-fetch/fetch-pdfs.sh              # pin a different release

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEST="$ROOT/specs/3gpp"
MANIFEST="${1:-$ROOT/tools/spec-fetch/pdf-manifest.txt}"
CATALOG="$ROOT/tools/spec-fetch/spec-catalog.tsv"
REL="${REL:-19}"

# catalog_lookup "29.503" -> "data-mgmt\tNudm" (empty if unlisted).
# Drives the destination subdir + the logical-name filename suffix.
catalog_lookup() {
  [[ -f "$CATALOG" ]] || return 0
  awk -F'\t' -v ts="$1" '!/^#/ && NF>=3 {
    gsub(/[ \r]/,"",$1); if ($1==ts) { gsub(/[ \r]/,"",$2); gsub(/[ \r]/,"",$3); print $2"\t"$3; exit }
  }' "$CATALOG"
}
# ETSI WAF rejects default curl UA; use a recent browser UA.
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0 Safari/537.36"

[[ -f "$MANIFEST" ]] || { echo "ERROR: manifest $MANIFEST missing" >&2; exit 1; }
mkdir -p "$DEST"

# "29.598" -> "129598" (ETSI prefixes 3GPP TS numbers with a "1").
ts_to_etsinum() {
  IFS=. read -r series num <<< "$1"
  printf '1%s%s\n' "$series" "$num"
}

# 129598 -> "129500_129599".
ts_to_seriesdir() {
  local n="$1"
  local hi=$((n / 100 * 100))
  printf '%d_%d\n' "$hi" "$((hi + 99))"
}

# Parse ETSI's plain-HTML directory listing into a sorted list of
# "MM.NN.PP_60" version-dir names.
list_versions() {
  curl -fsSL -A "$UA" --max-time 30 "$1" \
    | grep -oE 'HREF="[^"]+_60/"' \
    | sed -E 's|HREF="(.+/)([^/]+/)"|\2|; s|/$||'
}

main() {
  local downloaded=0 skipped=0 failed=0
  while IFS= read -r line; do
    line="${line%%#*}"          # strip inline comments
    line="${line//[[:space:]]/}" # strip whitespace
    [[ -z "$line" ]] && continue

    local ts="$line"
    local etsinum seriesdir dirurl latest verbare verstr fname out fileurl
    etsinum=$(ts_to_etsinum "$ts")
    seriesdir=$(ts_to_seriesdir "$etsinum")
    dirurl="https://www.etsi.org/deliver/etsi_ts/${seriesdir}/${etsinum}/"

    printf '[fetch-pdfs] TS %s ... ' "$ts"

    latest=$(list_versions "$dirurl" | grep -E "^${REL}\." | sort -V | tail -1 || true)
    if [[ -z "$latest" ]]; then
      echo "no Rel-${REL} version found"
      failed=$((failed + 1))
      continue
    fi

    # "19.05.00_60" -> verbare="19.05.00", verstr="190500"
    verbare=${latest%_60}
    verstr=${verbare//./}
    fname="ts_${etsinum}v${verstr}p.pdf"        # canonical ETSI name (download source)
    fileurl="${dirurl}${latest}/${fname}"

    # Place under specs/3gpp/<domain>/ with a __<LogicalName> suffix per
    # the catalog; unlisted TSes fall back to a flat file + a warning.
    local cat dom name outdir localname
    cat=$(catalog_lookup "$ts")
    dom=${cat%%$'\t'*}; name=${cat##*$'\t'}
    if [[ -n "$dom" && -n "$name" && "$dom" != "$cat" ]]; then
      outdir="$DEST/$dom"
      localname="ts_${etsinum}v${verstr}p__${name}.pdf"
    else
      echo "  (not in spec-catalog.tsv — placing flat; add an entry)" >&2
      outdir="$DEST"
      localname="$fname"
    fi
    mkdir -p "$outdir"
    out="$outdir/$localname"

    # Present-check is recursive + version-specific: any copy of this
    # exact version anywhere under specs/3gpp (flat legacy or organised).
    if find "$DEST" -type f -name "ts_${etsinum}v${verstr}p*.pdf" | grep -q .; then
      echo "already present ($localname)"
      skipped=$((skipped + 1))
      continue
    fi

    echo "v${verbare} -> $fname"
    if ! curl -fsSL -A "$UA" --max-time 180 -o "$out" "$fileurl"; then
      echo "  ! download failed: $fileurl" >&2
      rm -f "$out"
      failed=$((failed + 1))
      continue
    fi
    # Guard against the WAF returning HTML that just happens to save.
    if ! head -c 4 "$out" | grep -q '%PDF'; then
      echo "  ! downloaded file is not a PDF (first bytes != %PDF)" >&2
      rm -f "$out"
      failed=$((failed + 1))
      continue
    fi
    downloaded=$((downloaded + 1))
  done < "$MANIFEST"

  echo
  echo "[fetch-pdfs] downloaded=$downloaded skipped=$skipped failed=$failed"
  [[ "$failed" -eq 0 ]]
}

main
