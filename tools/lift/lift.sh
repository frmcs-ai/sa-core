#!/usr/bin/env bash
#
# tools/lift/lift.sh — REFERENCE ARTIFACT from a prior repo migration.
#
# This script was the one-shot lifter that bootstrapped `mmt-studio-core-cnf`
# from `mmt-studio-core-go`. It is preserved here as the canonical record of
# the lift-table mapping (which subtrees moved where, which were dropped) so
# the same migration to the present `mmt-studio-core` repo can be redone
# deterministically. It will NOT run cleanly as-is — to reuse you MUST:
#
#   1. Point REF at the source reference repo (Go monolith codebase).
#   2. Rewrite every `github.com/makemytechnology/mmt-studio-core-cnf` in
#      the OLD_NEW array to `github.com/makemytechnology/mmt-studio-core`.
#   3. Re-verify the LIFTS table — some entries already moved:
#      codecs/{tlv-3gpp-nas,tlv-3gpp-pfcp,asn1-go} now live under
#      codecs/{nasgen,pfcpgen,asn1go} as separate modules.
#   4. Decide whether the destination layout (internal/, pkg/, tools/)
#      still matches this repo's target layout.
#
# Original docstring (historical context):
#
# Copies well-tested business logic from the sibling reference repo
# (../mmt-studio-core-go) into this repo's layout, rewrites import paths to the
# new module, and runs `go mod tidy` + `go vet`.
#
# This script is intended to be run **once** during Phase 0 to bootstrap. It is
# idempotent — re-running it overwrites lifted directories with the latest
# reference content. After lift, the copied code is owned by this repo;
# upstream changes must be merged manually.
#
# Usage:
#   bash tools/lift/lift.sh                  # default: ../mmt-studio-core-go
#   REF=/abs/path/to/mmt-studio-core-go bash tools/lift/lift.sh
#   DRY_RUN=1 bash tools/lift/lift.sh        # show what would be copied
#
# Exit codes:
#   0  ok
#   1  reference repo not found
#   2  rsync / sed failed
#   3  go mod tidy failed
#   4  go vet failed
#   5  speccheck failed (cite count regressed)

set -Eeuo pipefail

# ---------- locate the reference repo ---------------------------------------

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REF="${REF:-$ROOT/../mmt-studio-core-go}"
DRY_RUN="${DRY_RUN:-0}"
RSYNC_FLAGS="-a --delete"
[[ "$DRY_RUN" == "1" ]] && RSYNC_FLAGS="$RSYNC_FLAGS --dry-run -v"

if [[ ! -d "$REF" ]]; then
  echo "ERROR: reference repo not found at $REF" >&2
  echo "       set REF=/path/to/mmt-studio-core-go and re-run" >&2
  exit 1
fi

REF="$(cd "$REF" && pwd)"
echo "[lift] reference repo: $REF"
echo "[lift] target repo   : $ROOT"
echo "[lift] dry run       : $DRY_RUN"
echo

# ---------- the lift table --------------------------------------------------
#
# Each row: SRC_REL_TO_REF -> DST_REL_TO_ROOT
# Trailing slash on SRC means "contents of"; absent means "the dir itself".

declare -a LIFTS=(
  # generic libs
  "libs/fsm/                       pkg/fsm/"
  "infra/timers/                   pkg/timers/"

  # codecs
  "codecs/tlv-3gpp-nas/            internal/codecs/nas/"
  "codecs/tlv-3gpp-pfcp/           internal/codecs/pfcp/"
  "codecs/asn1-go/                 internal/codecs/asn1/"

  # crypto + protocols
  "libs/sacrypto/                  internal/crypto/sacrypto/"
  "libs/sip/                       internal/proto/sip/"

  # OAM (excluding otel — we replace with full SDK wiring in internal/platform/otel)
  "oam/logger/                     internal/oam/logger/"
  "oam/pm/                         internal/oam/pm/"
  "oam/trace/                      internal/oam/trace/"
  "oam/fm/                         internal/oam/fm/"
  "oam/banner/                     internal/oam/banner/"
  "oam/cpupin/                     internal/oam/cpupin/"
  "oam/platform/                   internal/oam/platform/"

  # security
  "security/li/                    internal/security/li/"

  # infra primitives (excluding lb — we replace with cloud-native LB module)
  "infra/health/                   internal/platform/health/"
  "infra/lifecycle/                internal/platform/lifecycle/"
  "infra/plmn/                     internal/platform/plmn/"
  "infra/tac/                      internal/platform/tac/"
  "infra/roaming/                  internal/platform/roaming/"
  "infra/resilience/               internal/platform/resilience/"

  # NF business logic — all 15 NFs
  "nf/nrf/                         internal/nf/nrf/"
  "nf/udm/                         internal/nf/udm/"
  "nf/udr/                         internal/nf/udr/"
  "nf/ausf/                        internal/nf/ausf/"
  "nf/amf/                         internal/nf/amf/"
  "nf/smf/                         internal/nf/smf/"
  "nf/pcf/                         internal/nf/pcf/"
  "nf/nssf/                        internal/nf/nssf/"
  "nf/chf/                         internal/nf/chf/"
  "nf/smsf/                        internal/nf/smsf/"
  "nf/nwdaf/                       internal/nf/nwdaf/"
  "nf/af/                          internal/nf/af/"
  "nf/lmf/                         internal/nf/lmf/"
  "nf/gmlc/                        internal/nf/gmlc/"
  "nf/n3iwf/                       internal/nf/n3iwf/"
  "nf/upf/                         internal/nf/upf/"

  # spec verifier
  "nf/tools/speccheck/             tools/speccheck/"

  # database schemas (engine is rewritten, not lifted)
  "db/schemas/                     internal/db/schemas/"
  "db/crud/                        internal/db/crud/"

  # the spec corpus
  "specs/3gpp/                     specs/3gpp/"
  "specs/ietf/                     specs/ietf/"
)

# ---------- excluded paths under specific lifts -----------------------------
#
# Some reference NF subdirs have no place in a stateless cloud-native NF
# (in-memory caches, single-writer flushers, in-process hook registration).
# These are surgically removed after copy so the platform substitutes can
# take over.

declare -a POST_LIFT_REMOVE=(
  # UDM in-process caches + single-writer SQN flusher are replaced by Redis
  "internal/nf/udm/cache.go"
  "internal/nf/udm/sqn_flusher.go"
)

# ---------- the copy phase --------------------------------------------------

echo "[lift] copying ${#LIFTS[@]} subtrees…"
for row in "${LIFTS[@]}"; do
  src="${row%% *}"
  dst="${row##* }"
  src_path="$REF/${src%/}"
  dst_path="$ROOT/${dst%/}"

  if [[ ! -e "$src_path" ]]; then
    echo "  - SKIP (missing): $src"
    continue
  fi
  printf "  - %-38s -> %s\n" "$src" "$dst"
  if [[ "$DRY_RUN" != "1" ]]; then
    mkdir -p "$(dirname "$dst_path")"
    rsync $RSYNC_FLAGS "$src_path/" "$dst_path/" || { echo "rsync failed: $src" >&2; exit 2; }
  fi
done

# ---------- post-lift removals ---------------------------------------------

echo
echo "[lift] removing replaced files…"
for f in "${POST_LIFT_REMOVE[@]}"; do
  if [[ -e "$ROOT/$f" ]]; then
    echo "  - rm $f"
    [[ "$DRY_RUN" != "1" ]] && rm -f "$ROOT/$f"
  fi
done

# ---------- import-path rewrite --------------------------------------------
#
# The reference module path varies per Go workspace module. We rewrite every
# Go import that points into the reference into the new module's layout.
# Mappings reflect the LIFTS table above.

echo
echo "[lift] rewriting Go import paths…"

OLD_NEW=(
  # generic libs
  "github.com/mmt/mmt-studio-core/libs/fsm                        github.com/makemytechnology/mmt-studio-core-cnf/pkg/fsm"
  "github.com/mmt/mmt-studio-core/infra/timers                    github.com/makemytechnology/mmt-studio-core-cnf/pkg/timers"

  # codecs
  "github.com/mmt/mmt-studio-core/codecs/tlv-3gpp-nas             github.com/makemytechnology/mmt-studio-core-cnf/internal/codecs/nas"
  "github.com/mmt/mmt-studio-core/codecs/tlv-3gpp-pfcp            github.com/makemytechnology/mmt-studio-core-cnf/internal/codecs/pfcp"
  "github.com/mmt/mmt-studio-core/codecs/asn1-go                  github.com/makemytechnology/mmt-studio-core-cnf/internal/codecs/asn1"

  # crypto + protocols
  "github.com/mmt/mmt-studio-core/libs/sacrypto                   github.com/makemytechnology/mmt-studio-core-cnf/internal/crypto/sacrypto"
  "github.com/mmt/mmt-studio-core/libs/sip                        github.com/makemytechnology/mmt-studio-core-cnf/internal/proto/sip"

  # OAM
  "github.com/mmt/mmt-studio-core/oam/logger                      github.com/makemytechnology/mmt-studio-core-cnf/internal/oam/logger"
  "github.com/mmt/mmt-studio-core/oam/pm                          github.com/makemytechnology/mmt-studio-core-cnf/internal/oam/pm"
  "github.com/mmt/mmt-studio-core/oam/trace                       github.com/makemytechnology/mmt-studio-core-cnf/internal/oam/trace"
  "github.com/mmt/mmt-studio-core/oam/fm                          github.com/makemytechnology/mmt-studio-core-cnf/internal/oam/fm"
  "github.com/mmt/mmt-studio-core/oam/banner                      github.com/makemytechnology/mmt-studio-core-cnf/internal/oam/banner"
  "github.com/mmt/mmt-studio-core/oam/cpupin                      github.com/makemytechnology/mmt-studio-core-cnf/internal/oam/cpupin"
  "github.com/mmt/mmt-studio-core/oam/platform                    github.com/makemytechnology/mmt-studio-core-cnf/internal/oam/platform"

  # security
  "github.com/mmt/mmt-studio-core/security/li                     github.com/makemytechnology/mmt-studio-core-cnf/internal/security/li"

  # infra
  "github.com/mmt/mmt-studio-core/infra/health                    github.com/makemytechnology/mmt-studio-core-cnf/internal/platform/health"
  "github.com/mmt/mmt-studio-core/infra/lifecycle                 github.com/makemytechnology/mmt-studio-core-cnf/internal/platform/lifecycle"
  "github.com/mmt/mmt-studio-core/infra/plmn                      github.com/makemytechnology/mmt-studio-core-cnf/internal/platform/plmn"
  "github.com/mmt/mmt-studio-core/infra/tac                       github.com/makemytechnology/mmt-studio-core-cnf/internal/platform/tac"
  "github.com/mmt/mmt-studio-core/infra/roaming                   github.com/makemytechnology/mmt-studio-core-cnf/internal/platform/roaming"
  "github.com/mmt/mmt-studio-core/infra/resilience                github.com/makemytechnology/mmt-studio-core-cnf/internal/platform/resilience"

  # NF
  "github.com/mmt/mmt-studio-core/nf/                             github.com/makemytechnology/mmt-studio-core-cnf/internal/nf/"

  # db
  "github.com/mmt/mmt-studio-core/db/schemas                      github.com/makemytechnology/mmt-studio-core-cnf/internal/db/schemas"
  "github.com/mmt/mmt-studio-core/db/crud                         github.com/makemytechnology/mmt-studio-core-cnf/internal/db/crud"

  # speccheck — moves to tools/
  "github.com/mmt/mmt-studio-core/nf/tools/speccheck              github.com/makemytechnology/mmt-studio-core-cnf/tools/speccheck"

  # subsystems we removed (these imports must not survive — surface as compile errors)
  # github.com/mmt/mmt-studio-core/oam/otel    -> compile error (replaced by internal/platform/otel)
  # github.com/mmt/mmt-studio-core/infra/lb    -> compile error (replaced by internal/platform/lb)
  # github.com/mmt/mmt-studio-core/db/engine   -> compile error (replaced by internal/platform/store/cockroach)
  # github.com/mmt/mmt-studio-core/webservice  -> compile error (admin GUI dropped)
)

# rewrite in two passes (Go files, then go.mod files)
if [[ "$DRY_RUN" != "1" ]]; then
  # collect all Go files under lifted destinations
  mapfile -t GO_FILES < <(find \
    "$ROOT/internal" "$ROOT/pkg" "$ROOT/tools/speccheck" \
    -type f -name '*.go' 2>/dev/null)

  echo "  - rewriting ${#GO_FILES[@]} Go files…"
  for ((i=0; i<${#OLD_NEW[@]}; i+=2)); do
    old="${OLD_NEW[$i]}"
    new="${OLD_NEW[$((i+1))]}"
    # use a delimiter unlikely to appear in import paths
    if (( ${#GO_FILES[@]} > 0 )); then
      sed -i "s|${old}|${new}|g" "${GO_FILES[@]}" || { echo "sed failed: $old" >&2; exit 2; }
    fi
  done

  # remove stray nested go.mod files (lifted modules become subpackages)
  echo "  - removing nested go.mod files…"
  find "$ROOT/internal" "$ROOT/pkg" "$ROOT/tools/speccheck" \
    -name go.mod -o -name go.sum 2>/dev/null | while read -r f; do
      echo "    rm $f"
      rm -f "$f"
    done
fi

# ---------- finalize -------------------------------------------------------

if [[ "$DRY_RUN" == "1" ]]; then
  echo
  echo "[lift] DRY RUN complete — no files changed."
  exit 0
fi

echo
echo "[lift] running 'go mod tidy'…"
( cd "$ROOT" && $GOFLAGS go mod tidy ) || { echo "go mod tidy failed" >&2; exit 3; }

echo "[lift] running 'go vet ./...'…"
( cd "$ROOT" && go vet ./... ) || {
  echo "go vet failed — likely an import that referenced a removed subsystem" >&2
  echo "  candidates to check:" >&2
  echo "    github.com/mmt/mmt-studio-core/oam/otel       (replaced)" >&2
  echo "    github.com/mmt/mmt-studio-core/infra/lb       (replaced)" >&2
  echo "    github.com/mmt/mmt-studio-core/db/engine      (replaced)" >&2
  echo "    github.com/mmt/mmt-studio-core/webservice/... (dropped)" >&2
  exit 4
}

echo "[lift] running speccheck baseline…"
( cd "$ROOT" && go run ./cmd/speccheck ) || {
  echo "speccheck regression — cite count or strict-mode failure" >&2
  exit 5
}

echo
echo "[lift] DONE. Lifted code is now owned by this repo."
echo "[lift] next: run 'make ci' to confirm the full gate is green."
