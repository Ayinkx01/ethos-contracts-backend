#!/usr/bin/env bash
# Issue #1076 — CI guard: contract_impls/views.rs is read-only.
#
# Write paths (storage mutation, token transfers, ownership changes, auth-gated
# state changes) belong in the module named for their domain, so a reviewer
# auditing the write surface can find them by file name. This script fails when
# views.rs contains any storage write, token transfer or auth-gated mutation.
#
# The patterns are a conservative textual check: they catch the storage, token
# and auth primitives the contract uses. Keep new write helpers behind one of
# these names, or extend the list below.
#
# Usage: scripts/check_views_read_only.sh [path/to/views.rs]

set -euo pipefail

VIEWS_RS="${1:-contracts/ttl_vault/src/contract_impls/views.rs}"

if [ ! -f "$VIEWS_RS" ]; then
  echo "❌ views file not found: $VIEWS_RS"
  exit 1
fi

# Storage writes (.set / .remove / .extend_ttl), token movement (.transfer,
# token::Client), the storage-save helpers (Self::save*, Self::store*) and
# auth-gated mutation (require_auth).
PATTERN='\.set\(|\.remove\(|\.extend_ttl\(|\.transfer\(|token::Client|Self::save|Self::store|require_auth'

hits=$(grep -nE "$PATTERN" "$VIEWS_RS" || true)

if [ -n "$hits" ]; then
  echo "❌ $VIEWS_RS contains state-mutating code. Move these functions into the"
  echo "   module for their domain:"
  echo ""
  echo "$hits"
  exit 1
fi

echo "✅ $VIEWS_RS has no storage writes, token transfers or auth-gated mutations."
