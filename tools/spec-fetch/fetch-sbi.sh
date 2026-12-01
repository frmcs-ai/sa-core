#!/usr/bin/env bash
#
# tools/spec-fetch/fetch-sbi.sh — refresh vendored 3GPP SBI OpenAPI YAMLs.
#
# Pulls the files listed in sbi-manifest.txt from the 3GPP forge at the tag
# recorded in codecs/api/sbi/REL19/VERSION, into codecs/api/sbi/REL19/.
#
# Run once when bumping Rel-19.x.y or adding a new NF.

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEST="$ROOT/codecs/api/sbi/REL19"
MANIFEST="$ROOT/tools/spec-fetch/sbi-manifest.txt"
VERSION_FILE="$ROOT/codecs/api/sbi/REL19/VERSION"

if [[ ! -f "$VERSION_FILE" ]]; then
  echo "ERROR: $VERSION_FILE missing" >&2
  exit 1
fi
TAG="$(cat "$VERSION_FILE")"

if [[ ! -f "$MANIFEST" ]]; then
  echo "ERROR: $MANIFEST missing" >&2
  exit 1
fi

BASE_URL="https://forge.3gpp.org/rep/all/5G_APIs/-/raw/${TAG}"
echo "[spec-fetch] tag: $TAG"
echo "[spec-fetch] dest: $DEST"

mkdir -p "$DEST"
while IFS= read -r f; do
  [[ -z "$f" || "$f" =~ ^# ]] && continue
  echo "  - $f"
  curl -fsSL "${BASE_URL}/${f}" -o "${DEST}/${f}" || {
    echo "  ! FAILED: ${f}" >&2
    exit 2
  }
done < "$MANIFEST"

echo "[spec-fetch] done. next: make gen"
