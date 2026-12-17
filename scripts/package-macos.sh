#!/usr/bin/env bash
# Builds the macOS release: Nybble.app, Nybble-v<version>-<arch>.dmg and
# nybble-v<version>-<arch>.tar.gz, whose files sit in a top-level nybble-v<version>-<arch>/ directory.
#
# Usage: scripts/package-macos.sh [--version <version>] [--out-dir <dir>] [--universal]
#            [--binary <prebuilt nybble>] [--skip-dmg] [--require-notarization]
#
# Signing: APPLE_SIGNING_IDENTITY (and APPLE_KEYCHAIN_PATH, if the identity is in a separate
# keychain) selects a Developer ID Application identity; without it, everything is signed ad hoc.
# Notarization needs either APPLE_API_KEY_P8, APPLE_API_KEY_ID and APPLE_API_ISSUER_ID, or
# APPLE_ID, APPLE_TEAM_ID and APPLE_APP_PASSWORD; without them, signed artifacts are not notarized.
# --require-notarization makes either fallback an error, before anything is built. CI passes it for
# release tags, so that a missing or expired secret can never publish artifacts that Gatekeeper
# blocks.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION=""
BINARY_PATH=""
UNIVERSAL=0
OUT_DIR="${ROOT_DIR}/dist"
SKIP_DMG=0
REQUIRE_NOTARIZATION=0
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="${2#v}"
            shift 2
            ;;
        --binary)
            BINARY_PATH="$2"
            shift 2
            ;;
        --universal)
            UNIVERSAL=1
            shift
            ;;
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --skip-dmg)
            SKIP_DMG=1
            shift
            ;;
        --require-notarization)
            REQUIRE_NOTARIZATION=1
            shift
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

has_notary_credentials() {
    if [[ -n "${APPLE_API_KEY_P8:-}" && -n "${APPLE_API_KEY_ID:-}" && -n "${APPLE_API_ISSUER_ID:-}" ]]; then
        return 0
    fi
    if [[ -n "${APPLE_ID:-}" && -n "${APPLE_TEAM_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" ]]; then
        return 0
    fi
    return 1
}

if [[ -z "${APPLE_SIGNING_IDENTITY:-}" ]]; then
    if [[ "$REQUIRE_NOTARIZATION" -eq 1 ]]; then
        echo "--require-notarization: APPLE_SIGNING_IDENTITY is not set, so the artifacts would be signed ad hoc." >&2
        exit 1
    fi
    echo "APPLE_SIGNING_IDENTITY is not set: signing ad hoc. Gatekeeper blocks downloaded copies of ad-hoc-signed apps." >&2
elif ! has_notary_credentials; then
    if [[ "$REQUIRE_NOTARIZATION" -eq 1 ]]; then
        echo "--require-notarization: no notary credentials are set (APPLE_API_KEY_P8, APPLE_API_KEY_ID and APPLE_API_ISSUER_ID, or APPLE_ID, APPLE_TEAM_ID and APPLE_APP_PASSWORD)." >&2
        exit 1
    fi
    echo "No notary credentials are set: the artifacts are signed but not notarized." >&2
fi

if [[ -z "$VERSION" ]]; then
    VERSION="$(awk -F'"' '/^version *= *"/ { print $2; exit }' "${ROOT_DIR}/Cargo.toml")"
fi
BUNDLE_VERSION="${VERSION%%-*}"

# Build for the oldest macOS that the app bundle declares (LSMinimumSystemVersion in Info.plist), so
# that no slice of the binary claims to run on an older macOS than the bundle does. Without this,
# rustc targets macOS 10.12 for x86_64, although the binary links frameworks that need macOS 11.
MACOSX_DEPLOYMENT_TARGET="$(python3 -c 'import plistlib, sys; print(plistlib.load(open(sys.argv[1], "rb"))["LSMinimumSystemVersion"])' \
    "${ROOT_DIR}/packaging/macos/Info.plist.template")"
export MACOSX_DEPLOYMENT_TARGET

if [[ ! -f "${ROOT_DIR}/packaging/icons/nybble.icns" ]]; then
    python3 "${ROOT_DIR}/scripts/generate_icons.py"
fi

mkdir -p "$OUT_DIR"
WORK_TMP="$(mktemp -d)"
trap 'rm -rf "$WORK_TMP"' EXIT

# Third-party notices for the app bundle, the tarball and the DMG. Generated before the build, so
# that a missing cargo-about stops the script early.
NOTICES="${OUT_DIR}/THIRD-PARTY-NOTICES.txt"
"${ROOT_DIR}/scripts/third-party-notices.sh" "$NOTICES"

if [[ "$UNIVERSAL" -eq 1 ]]; then
    cargo build --locked --release -p nybble-app --target aarch64-apple-darwin
    cargo build --locked --release -p nybble-app --target x86_64-apple-darwin
    BIN_ARM64="${TARGET_DIR}/aarch64-apple-darwin/release/nybble"
    BIN_X86_64="${TARGET_DIR}/x86_64-apple-darwin/release/nybble"
    UNI_BIN="${WORK_TMP}/nybble-universal"
    lipo -create "$BIN_ARM64" "$BIN_X86_64" -output "$UNI_BIN"
    BINARY_PATH="$UNI_BIN"
    ARCH_TAG="universal-macos"
else
    if [[ -z "$BINARY_PATH" ]]; then
        cargo build --locked --release -p nybble-app
        BINARY_PATH="${TARGET_DIR}/release/nybble"
    fi
    HOST_ARCH="$(uname -m)"
    if [[ "$HOST_ARCH" == "arm64" ]]; then
        ARCH_TAG="aarch64-macos"
    else
        ARCH_TAG="${HOST_ARCH}-macos"
    fi
fi

APP_BUNDLE="${OUT_DIR}/Nybble.app"
rm -rf "$APP_BUNDLE"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources/schemas"

cp "$BINARY_PATH" "${APP_BUNDLE}/Contents/MacOS/nybble"
chmod +x "${APP_BUNDLE}/Contents/MacOS/nybble"
cp "${ROOT_DIR}/packaging/icons/nybble.icns" "${APP_BUNDLE}/Contents/Resources/nybble.icns"
cp "${ROOT_DIR}/schemas/"*.toml "${APP_BUNDLE}/Contents/Resources/schemas/"
# Added before signing: files added to the bundle later would break its signature.
cp "${ROOT_DIR}/LICENSE-MIT" "${ROOT_DIR}/LICENSE-APACHE" "$NOTICES" "${APP_BUNDLE}/Contents/Resources/"
sed -e "s|@VERSION@|${VERSION}|g" -e "s|@BUNDLE_VERSION@|${BUNDLE_VERSION}|g" \
    "${ROOT_DIR}/packaging/macos/Info.plist.template" > "${APP_BUNDLE}/Contents/Info.plist"

notarize_artifact() {
    local target="$1"
    local out=""
    local rc=0

    if [[ -n "${APPLE_API_KEY_P8:-}" && -n "${APPLE_API_KEY_ID:-}" && -n "${APPLE_API_ISSUER_ID:-}" ]]; then
        local key_file="${WORK_TMP}/AuthKey_${APPLE_API_KEY_ID}.p8"
        if [[ "$APPLE_API_KEY_P8" == *"BEGIN PRIVATE KEY"* ]]; then
            printf '%s\n' "$APPLE_API_KEY_P8" > "$key_file"
        else
            python3 -c 'import base64, os, pathlib, sys; pathlib.Path(sys.argv[1]).write_bytes(base64.b64decode(os.environ["APPLE_API_KEY_P8"].strip()))' "$key_file"
        fi
        chmod 600 "$key_file"
        out="$(xcrun notarytool submit "$target" \
            --key "$key_file" \
            --key-id "$APPLE_API_KEY_ID" \
            --issuer "$APPLE_API_ISSUER_ID" \
            --no-progress \
            --output-format json \
            --wait \
            --timeout 15m 2>&1)" || rc=$?
        rm -f "$key_file"
    elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_TEAM_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" ]]; then
        out="$(xcrun notarytool submit "$target" \
            --apple-id "$APPLE_ID" \
            --team-id "$APPLE_TEAM_ID" \
            --password "$APPLE_APP_PASSWORD" \
            --no-progress \
            --output-format json \
            --wait \
            --timeout 15m 2>&1)" || rc=$?
    else
        echo "Notary credentials are not configured." >&2
        return 1
    fi

    printf '%s\n' "$out"
    if [[ "$rc" -ne 0 ]]; then
        return "$rc"
    fi

    python3 -c '
import json, sys
data = json.loads(sys.argv[1])
if data.get("status") != "Accepted":
    print(f"Notarization failed: {data}", file=sys.stderr)
    sys.exit(1)
' "$out"
}

staple_with_retry() {
    local target="$1"
    local attempt
    for attempt in 1 2 3; do
        if xcrun stapler staple "$target"; then
            return 0
        fi
        if [[ "$attempt" -lt 3 ]]; then
            echo "Stapling attempt ${attempt} failed for ${target}; retrying in 5s..." >&2
            sleep 5
        fi
    done
    echo "Failed to staple ${target} after 3 attempts" >&2
    return 1
}

# Gives a staged tarball tree fixed modes: 0755 for directories and the nybble binary, 0644 for
# every other file. Copies would otherwise carry the checkout's modes and the umask.
normalize_modes() {
    local dir="$1"
    find "$dir" -type d -exec chmod 0755 {} +
    find "$dir" -type f -exec chmod 0644 {} +
    chmod 0755 "${dir}/nybble"
}

SIGN_ID=""
KEYCHAIN_ARGS=()
if [[ -n "${APPLE_KEYCHAIN_PATH:-}" ]]; then
    KEYCHAIN_ARGS=(--keychain "$APPLE_KEYCHAIN_PATH")
fi

if [[ -n "${APPLE_SIGNING_IDENTITY:-}" ]]; then
    if [[ -n "${APPLE_KEYCHAIN_PATH:-}" ]]; then
        FIND_OUT="$(security find-identity -v -p codesigning "$APPLE_KEYCHAIN_PATH")"
    else
        FIND_OUT="$(security find-identity -v -p codesigning)"
    fi
    SIGN_ID="$APPLE_SIGNING_IDENTITY"
    if ! printf '%s\n' "$FIND_OUT" | grep -Fq "$SIGN_ID"; then
        RESOLVED_SHA="$(printf '%s\n' "$FIND_OUT" | awk '/Developer ID Application:/ { print $2; exit }')"
        if [[ -n "$RESOLVED_SHA" ]]; then
            SIGN_ID="$RESOLVED_SHA"
        fi
    fi
fi

if [[ -n "$SIGN_ID" ]]; then
    codesign "${KEYCHAIN_ARGS[@]}" --force --options runtime --timestamp --sign "$SIGN_ID" "${APP_BUNDLE}/Contents/MacOS/nybble"
    codesign "${KEYCHAIN_ARGS[@]}" --deep --force --options runtime --timestamp --sign "$SIGN_ID" "$APP_BUNDLE"
else
    codesign --deep --force --sign - "$APP_BUNDLE"
fi
codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"

if [[ -n "$SIGN_ID" ]] && has_notary_credentials; then
    NOTARY_ZIP="${OUT_DIR}/Nybble-notary.zip"
    ditto -c -k --keepParent "$APP_BUNDLE" "$NOTARY_ZIP"
    notarize_artifact "$NOTARY_ZIP"
    rm -f "$NOTARY_ZIP"
    staple_with_retry "$APP_BUNDLE"
    # At this verbosity spctl also prints an origin= line with the signing certificate's subject,
    # which names the developer and the team. Keep it out of the (public) release log; the
    # assessment's result and its source line stay.
    spctl --assess --type execute --verbose=2 "$APP_BUNDLE" 2>&1 | sed '/^origin=/d'
fi

# Portable CLI tarball (signs/notarizes standalone Mach-O binary without app-bundle Info.plist binding).
# All files sit in one top-level directory named after the archive, and every member is owned by
# root (0/0), so extracting it, even as root, never changes the owner or mode of the directory it
# is extracted into.
TAR_ROOT="nybble-v${VERSION}-${ARCH_TAG}"
TAR_PARENT="${OUT_DIR}/stage-tar"
TAR_STAGE="${TAR_PARENT}/${TAR_ROOT}"
rm -rf "$TAR_PARENT"
mkdir -p "$TAR_STAGE"
cp "$BINARY_PATH" "${TAR_STAGE}/nybble"
chmod +x "${TAR_STAGE}/nybble"
if [[ -n "$SIGN_ID" ]]; then
    codesign "${KEYCHAIN_ARGS[@]}" --force --options runtime --timestamp --sign "$SIGN_ID" "${TAR_STAGE}/nybble"
else
    codesign --force --sign - "${TAR_STAGE}/nybble"
fi
codesign --verify --strict --verbose=2 "${TAR_STAGE}/nybble"

if [[ -n "$SIGN_ID" ]] && has_notary_credentials; then
    CLI_NOTARY_ZIP="${OUT_DIR}/nybble-cli-notary.zip"
    ditto -c -k "$TAR_STAGE" "$CLI_NOTARY_ZIP"
    notarize_artifact "$CLI_NOTARY_ZIP"
    rm -f "$CLI_NOTARY_ZIP"
fi

mkdir -p "${TAR_STAGE}/schemas"
cp "${ROOT_DIR}/schemas/"*.toml "${TAR_STAGE}/schemas/"
cp "${ROOT_DIR}/LICENSE-MIT" "${ROOT_DIR}/LICENSE-APACHE" "$NOTICES" "${ROOT_DIR}/README.md" "${TAR_STAGE}/"
normalize_modes "$TAR_STAGE"

TAR_NAME="${TAR_ROOT}.tar.gz"
# /usr/bin/tar is bsdtar on every macOS (a GNU tar earlier on PATH would reject these options).
# COPYFILE_DISABLE keeps AppleDouble (._*) entries for extended attributes out of the archive.
COPYFILE_DISABLE=1 /usr/bin/tar --uid 0 --gid 0 --numeric-owner -C "$TAR_PARENT" -czf "${OUT_DIR}/${TAR_NAME}" "$TAR_ROOT"
(cd "$OUT_DIR" && shasum -a 256 "$TAR_NAME" > "${TAR_NAME}.sha256")
rm -rf "$TAR_PARENT"

if [[ "$SKIP_DMG" -eq 0 ]]; then
    DMG_STAGE="${OUT_DIR}/stage-dmg"
    rm -rf "$DMG_STAGE"
    mkdir -p "$DMG_STAGE"
    cp -R "$APP_BUNDLE" "${DMG_STAGE}/"
    ln -s /Applications "${DMG_STAGE}/Applications"
    cp "${ROOT_DIR}/LICENSE-MIT" "${ROOT_DIR}/LICENSE-APACHE" "$NOTICES" "${DMG_STAGE}/"

    DMG_NAME="Nybble-v${VERSION}-${ARCH_TAG}.dmg"
    rm -f "${OUT_DIR}/${DMG_NAME}"
    hdiutil create -volname "Nybble ${VERSION}" -srcfolder "$DMG_STAGE" -ov -format UDZO "${OUT_DIR}/${DMG_NAME}"

    if [[ -n "$SIGN_ID" ]]; then
        codesign "${KEYCHAIN_ARGS[@]}" --force --timestamp --sign "$SIGN_ID" "${OUT_DIR}/${DMG_NAME}"
        codesign --verify --verbose=2 "${OUT_DIR}/${DMG_NAME}"
        if has_notary_credentials; then
            notarize_artifact "${OUT_DIR}/${DMG_NAME}"
            staple_with_retry "${OUT_DIR}/${DMG_NAME}"
        fi
    fi
    (cd "$OUT_DIR" && shasum -a 256 "$DMG_NAME" > "${DMG_NAME}.sha256")
    rm -rf "$DMG_STAGE"
fi

echo "macOS artifacts created in ${OUT_DIR}:"
ls -lh "$OUT_DIR"
