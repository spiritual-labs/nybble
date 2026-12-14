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

if [[ -n "${APPLE_SIGNING_IDENTITY:-}" ]]; then
    codesign --deep --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$APP_BUNDLE"
else
    codesign --deep --force --sign - "$APP_BUNDLE"
fi
codesign --verify --strict --verbose=2 "$APP_BUNDLE"

if [[ -n "${APPLE_ID:-}" && -n "${APPLE_TEAM_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" ]]; then
    NOTARY_ZIP="${OUT_DIR}/Nybble-notary.zip"
    ditto -c -k --keepParent "$APP_BUNDLE" "$NOTARY_ZIP"
    xcrun notarytool submit "$NOTARY_ZIP" \
        --apple-id "$APPLE_ID" \
        --team-id "$APPLE_TEAM_ID" \
        --password "$APPLE_APP_PASSWORD" \
        --wait
    xcrun stapler staple "$APP_BUNDLE"
    rm -f "$NOTARY_ZIP"
fi

# Portable CLI tarball (includes standalone signed binary, example schemas, and licenses)
TAR_STAGE="${OUT_DIR}/stage-tar"
rm -rf "$TAR_STAGE"
mkdir -p "${TAR_STAGE}/schemas"
cp "$BINARY_PATH" "${TAR_STAGE}/nybble"
chmod +x "${TAR_STAGE}/nybble"
if [[ -n "${APPLE_SIGNING_IDENTITY:-}" ]]; then
    codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" "${TAR_STAGE}/nybble"
else
    codesign --force --sign - "${TAR_STAGE}/nybble"
fi
codesign --verify --strict "${TAR_STAGE}/nybble"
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

    if [[ -n "${APPLE_SIGNING_IDENTITY:-}" ]]; then
        codesign --force --timestamp --sign "$APPLE_SIGNING_IDENTITY" "${OUT_DIR}/${DMG_NAME}"
    fi
    if [[ -n "${APPLE_ID:-}" && -n "${APPLE_TEAM_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" ]]; then
        xcrun notarytool submit "${OUT_DIR}/${DMG_NAME}" \
            --apple-id "$APPLE_ID" \
            --team-id "$APPLE_TEAM_ID" \
            --password "$APPLE_APP_PASSWORD" \
            --wait
        xcrun stapler staple "${OUT_DIR}/${DMG_NAME}"
    fi
    (cd "$OUT_DIR" && shasum -a 256 "$DMG_NAME" > "${DMG_NAME}.sha256")
    rm -rf "$DMG_STAGE"
fi

echo "macOS artifacts created in ${OUT_DIR}:"
ls -lh "$OUT_DIR"
