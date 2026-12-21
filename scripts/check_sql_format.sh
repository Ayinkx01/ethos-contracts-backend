#!/usr/bin/env bash
# Guard against building SQL queries with format! (see issue #1133).
#
# SQL must be constructed with bound parameters, never with format! string
# interpolation. This script scans backend/src for format! calls that contain
# SQL keywords and fails if any are found.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="${ROOT_DIR}/backend/src"

if [[ ! -d "${SRC_DIR}" ]]; then
    echo "check_sql_format: source directory not found: ${SRC_DIR}" >&2
    exit 1
fi

# SQL keywords that should never appear inside a format! call.
SQL_KEYWORDS='SELECT|INSERT|UPDATE|DELETE|LIMIT|OFFSET|WHERE|FROM|JOIN|VALUES|ORDER BY|GROUP BY'

# Find format! invocations (including format_args!-style multiline calls) and
# flag any that contain a SQL keyword. We scan line-by-line for the opening of
# a format! call and also inspect the following lines up to the closing paren
# so multiline format! calls are caught.
matches="$(grep -rnE --include='*.rs' "format!(" "${SRC_DIR}" || true)"

if [[ -z "${matches}" ]]; then
    echo "check_sql_format: no format! calls found in ${SRC_DIR}"
    exit 0
fi

violations=""

while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    file="${line%%:*}"
    rest="${line#*:}"
    lineno="${rest%%:*}"
    content="${rest#*:}"

    # Check the format! line itself.
    if echo "${content}" | grep -qE "${SQL_KEYWORDS}"; then
        violations+="${file}:${lineno}: ${content}"$'\n'
        continue
    fi

    # Check up to the next 10 lines for a SQL keyword inside a multiline
    # format! call, stopping at the first line that closes the call.
    end=$((lineno + 10))
    block="$(sed -n "${lineno},${end}p" "${file}")"
    if echo "${block}" | grep -qE "${SQL_KEYWORDS}"; then
        violations+="${file}:${lineno}: ${content}"$'\n'
    fi
done <<< "${matches}"

if [[ -n "${violations}" ]]; then
    echo "check_sql_format: SQL keywords found inside format! calls." >&2
    echo "Bind values as query parameters instead of interpolating them." >&2
    echo "" >&2
    printf '%s' "${violations}" >&2
    exit 1
fi

echo "check_sql_format: OK (no SQL keywords inside format! calls)"
exit 0