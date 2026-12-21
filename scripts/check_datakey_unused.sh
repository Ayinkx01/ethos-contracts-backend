#!/usr/bin/env bash
# Issue #1075 — CI guard: every `DataKey` variant must be referenced.
#
# A variant that no code constructs is a dead storage feature: it hides
# unfinished work and makes storage audits harder. This script fails when any
# variant of `DataKey` (contracts/ttl_vault/src/types.rs) has no `DataKey::<Name>`
# reference anywhere in the ttl_vault crate source. Remove the variant, or wire
# it up to a feature with tests, before merging.
#
# Usage: scripts/check_datakey_unused.sh [path/to/types.rs] [path/to/src-dir]

set -euo pipefail

TYPES_RS="${1:-contracts/ttl_vault/src/types.rs}"
SRC_DIR="${2:-contracts/ttl_vault/src}"

if [ ! -f "$TYPES_RS" ]; then
  echo "❌ types file not found: $TYPES_RS"
  exit 1
fi

# Variants are the 4-space-indented, capitalised identifiers inside the enum
# body. Doc comments (`///`), line comments (`//`) and attributes (`#[`) do not
# match because they do not start with a capital letter.
variants=$(awk '
  /^pub enum DataKey[[:space:]]*\{/ { in_enum = 1; next }
  in_enum && /^\}/ { exit }
  in_enum && match($0, /^    [A-Z][A-Za-z0-9]*/) {
    print substr($0, RSTART + 4, RLENGTH - 4)
  }
' "$TYPES_RS")

if [ -z "$variants" ]; then
  echo "❌ no DataKey variants found in $TYPES_RS (parser out of date?)"
  exit 1
fi

unused=0
count=0
while IFS= read -r name; do
  count=$((count + 1))
  refs=$(grep -rhoE "DataKey::${name}([^A-Za-z0-9_]|\$)" --include='*.rs' "$SRC_DIR" | wc -l || true)
  if [ "$refs" -eq 0 ]; then
    echo "❌ DataKey::${name} is never referenced in $SRC_DIR"
    unused=$((unused + 1))
  fi
done <<< "$variants"

if [ "$unused" -gt 0 ]; then
  echo ""
  echo "$unused unreferenced DataKey variant(s) out of $count."
  echo "Remove each variant from $TYPES_RS, or wire it to a feature with tests."
  exit 1
fi

echo "✅ All $count DataKey variants are referenced."
