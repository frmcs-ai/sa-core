set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
CAT=tools/spec-fetch/spec-catalog.tsv
OUT=specs/3gpp/INDEX.md
{
  echo "<!-- Generated from tools/spec-fetch/spec-catalog.tsv — do not edit by hand. -->"
  echo "<!-- Regenerate: tools/spec-fetch/gen-index.sh -->"
  echo
  echo "# 3GPP spec corpus — index"
  echo
  echo "PDFs are organised by feature under \`specs/3gpp/<domain>/\`, filenames"
  echo "suffixed with a logical name. speccheck resolves them recursively by the"
  echo "\`ts_<num>v\` prefix, so this layout is free to change."
  echo
  # domains in first-seen order
  domains=$(awk -F'\t' '!/^#/ && NF>=3 {gsub(/[ \r]/,"",$2); print $2}' "$CAT" | awk '!seen[$0]++')
  for d in $domains; do
    echo "## $d"
    echo
    echo "| TS | Logical name | File |"
    echo "|----|--------------|------|"
    awk -F'\t' -v dom="$d" '!/^#/ && NF>=3 {gsub(/[ \r]/,"",$1);gsub(/[ \r]/,"",$2);gsub(/[ \r]/,"",$3); if($2==dom) print $1"\t"$3}' "$CAT" \
    | sort | while IFS=$'\t' read -r ts name; do
        # resolve actual file basename
        etsinum=$(echo "1${ts}" | tr -d '.')
        file=$(find "specs/3gpp/$d" -type f -name "ts_${etsinum}v*p__*.pdf" -printf '%f\n' 2>/dev/null | head -1)
        echo "| $ts | $name | ${file:-—} |"
      done
    echo
  done
} > "$OUT"
echo "wrote $OUT ($(grep -c '^|' "$OUT") table rows)"
