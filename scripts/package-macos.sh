#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION=""
BINARY_PATH=""
UNIVERSAL=0
OUT_DIR="${ROOT_DIR}/dist"
SKIP_DMG=0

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
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

if [[ -z "$VERSION" ]]; then
    VERSION="$(awk -F'"' '/^version *= *"/ { print $2; exit }' "${ROOT_DIR}/Cargo.toml")"
fi
BUNDLE_VERSION="${VERSION%%-*}"

if [[ ! -f "${ROOT_DIR}/packaging/icons/nybble.icns" ]]; then
    python3 "${ROOT_DIR}/scripts/generate_icons.py"
fi

mkdir -p "$OUT_DIR"
WORK_TMP="$(mktemp -d)"
trap 'rm -rf "$WORK_TMP"' EXIT

if [[ "$UNIVERSAL" -eq 1 ]]; then
    cargo build --release -p nybble-app --target aarch64-apple-darwin
    cargo build --release -p nybble-app --target x86_64-apple-darwin
    BIN_ARM64="${ROOT_DIR}/target/aarch64-apple-darwin/release/nybble"
    BIN_X86_64="${ROOT_DIR}/target/x86_64-apple-darwin/release/nybble"
    UNI_BIN="${WORK_TMP}/nybble-universal"
    lipo -create "$BIN_ARM64" "$BIN_X86_64" -output "$UNI_BIN"
    BINARY_PATH="$UNI_BIN"
    ARCH_TAG="universal-macos"
else
    if [[ -z "$BINARY_PATH" ]]; then
        cargo build --release -p nybble-app
        BINARY_PATH="${ROOT_DIR}/target/release/nybble"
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
sed -e "s|@VERSION@|${VERSION}|g" -e "s|@BUNDLE_VERSION@|${BUNDLE_VERSION}|g" \
    "${ROOT_DIR}/packaging/macos/Info.plist.template" > "${APP_BUNDLE}/Contents/Info.plist"

has_notary_credentials() {
    if [[ -n "${APPLE_API_KEY_P8:-}" && -n "${APPLE_API_KEY_ID:-}" && -n "${APPLE_API_ISSUER_ID:-}" ]]; then
        return 0
    fi
    if [[ -n "${APPLE_ID:-}" && -n "${APPLE_TEAM_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" ]]; then
        return 0
    fi
    return 1
}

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
    spctl --assess --type execute --verbose=2 "$APP_BUNDLE"
fi

# Portable CLI tarball (signs/notarizes standalone Mach-O binary without app-bundle Info.plist binding)
TAR_STAGE="${OUT_DIR}/stage-tar"
rm -rf "$TAR_STAGE"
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
cp "${ROOT_DIR}/LICENSE-MIT" "${ROOT_DIR}/LICENSE-APACHE" "${ROOT_DIR}/README.md" "${TAR_STAGE}/"

TAR_NAME="nybble-v${VERSION}-${ARCH_TAG}.tar.gz"
tar -C "$TAR_STAGE" -czf "${OUT_DIR}/${TAR_NAME}" .
(cd "$OUT_DIR" && shasum -a 256 "$TAR_NAME" > "${TAR_NAME}.sha256")
rm -rf "$TAR_STAGE"

if [[ "$SKIP_DMG" -eq 0 ]]; then
    DMG_STAGE="${OUT_DIR}/stage-dmg"
    rm -rf "$DMG_STAGE"
    mkdir -p "$DMG_STAGE"
    cp -R "$APP_BUNDLE" "${DMG_STAGE}/"
    ln -s /Applications "${DMG_STAGE}/Applications"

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
