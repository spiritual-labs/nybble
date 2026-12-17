#!/usr/bin/env bash
# Generates THIRD-PARTY-NOTICES.txt, the third-party notices file that ships in every release
# artifact. package-linux.sh and package-macos.sh call it; scripts/third-party-notices.ps1 is the
# same generator for package-windows.ps1. Keep the two scripts in step.
#
# Usage: scripts/third-party-notices.sh OUTPUT
#
# Steps:
#   1. Require cargo-about 0.9.3.
#   2. `cargo fetch --locked` downloads the locked crate sources for every target, checked against
#      the Cargo.lock checksums. Set CARGO_NET_OFFLINE=true if they are already downloaded.
#   3. cargo-about renders packaging/licenses/THIRD-PARTY-NOTICES.hbs with about.toml. --frozen
#      keeps it offline: it reads only Cargo.lock and the downloaded sources.
#   4. Fail if no crate license was rendered, if a crate has no license file that is accounted
#      for (UNRESOLVED-LICENSE), or if a license text still holds template placeholders.
#   5. Replace each "@@include NAME@@" line with packaging/licenses/NAME and write OUTPUT with
#      LF line endings.
set -euo pipefail

CARGO_ABOUT_VERSION="0.9.3"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LICENSES_DIR="${ROOT_DIR}/packaging/licenses"

# Placeholders from generic license templates. cargo-about falls back to such a template when it
# cannot find a crate's own license file; resolve that with a clarification in about.toml.
PLACEHOLDERS=(
  '<year>' '<YEAR>' '<copyright holders>' '<COPYRIGHT HOLDER>' '<owner>' '<OWNER>'
  '<organization>' '<ORGANIZATION>' '[yyyy]' '[year]' '[fullname]' '[name of copyright owner]'
)
# The appendix of the Apache License 2.0 holds this placeholder line as part of the license text.
APACHE_APPENDIX_LINE='Copyright [yyyy] [name of copyright owner]'

fail() {
  echo "error: THIRD-PARTY-NOTICES.txt: $*" >&2
  exit 1
}

if [[ $# -ne 1 || -z "$1" ]]; then
  echo "Usage: $0 OUTPUT" >&2
  exit 2
fi
mkdir -p "$(dirname "$1")"
OUTPUT="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"

installed="$(cargo about --version 2>/dev/null || true)"
if [[ "$installed" != "cargo-about ${CARGO_ABOUT_VERSION}" ]]; then
  fail "cargo-about ${CARGO_ABOUT_VERSION} is required (found: ${installed:-none}). Install it with: cargo install --locked --version ${CARGO_ABOUT_VERSION} --features cli cargo-about"
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

cd "$ROOT_DIR"
cargo fetch --locked
cargo about generate --frozen --fail -c about.toml -m crates/nybble-app/Cargo.toml \
  -o "${WORK_DIR}/rendered.txt" packaging/licenses/THIRD-PARTY-NOTICES.hbs
tr -d '\r' < "${WORK_DIR}/rendered.txt" > "${WORK_DIR}/notices.txt"

if ! grep -q -x -F 'Used by:' "${WORK_DIR}/notices.txt"; then
  fail "cargo-about rendered no crate licenses"
fi
if grep -n -F 'UNRESOLVED-LICENSE' "${WORK_DIR}/notices.txt" >&2; then
  fail "the crates above have no license file; see packaging/licenses/THIRD-PARTY-NOTICES.hbs"
fi
pattern_args=()
for placeholder in "${PLACEHOLDERS[@]}"; do
  pattern_args+=(-e "$placeholder")
done
placeholder_lines="$(
  sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' "${WORK_DIR}/notices.txt" \
    | grep -n -v -x -F "$APACHE_APPENDIX_LINE" \
    | grep -F "${pattern_args[@]}" || true
)"
if [[ -n "$placeholder_lines" ]]; then
  echo "$placeholder_lines" >&2
  fail "the lines above hold license template placeholders; add clarifications to about.toml"
fi

while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" =~ ^@@include\ ([A-Za-z0-9._-]+)@@$ ]]; then
    include="${LICENSES_DIR}/${BASH_REMATCH[1]}"
    [[ -f "$include" ]] || fail "missing included file ${include}"
    tr -d '\r' < "$include"
    if [[ -n "$(tail -c 1 "$include")" ]]; then
      printf '\n'
    fi
  elif [[ "$line" == @@include* ]]; then
    fail "malformed include line: ${line}"
  else
    printf '%s\n' "$line"
  fi
done < "${WORK_DIR}/notices.txt" > "${WORK_DIR}/final.txt"

mv "${WORK_DIR}/final.txt" "$OUTPUT"
echo "Generated ${OUTPUT}"
