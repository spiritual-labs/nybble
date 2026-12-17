#!/usr/bin/env bash
# Builds the Linux release: nybble-v<version>-x86_64-linux.tar.gz, whose files sit in a top-level
# nybble-v<version>-x86_64-linux/ directory, and Nybble.AppDir, which becomes an AppImage when
# appimagetool is on PATH.
#
# Usage: scripts/package-linux.sh [--version <version>] [--out-dir <dir>] [--glibc <baseline>]
#            [--binary <prebuilt nybble>]
#
# Without --binary, the script builds nybble-app with cargo (with cargo-zigbuild for --glibc).
# --glibc fails the script if the binary needs a newer glibc than the baseline; CI uses 2.28.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION=""
BINARY_PATH=""
OUT_DIR="${ROOT_DIR}/dist"
ARCH_TAG="x86_64-linux"
GLIBC_BASELINE=""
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
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --glibc)
            GLIBC_BASELINE="$2"
            shift 2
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

# Third-party notices for the tarball and the AppImage. Generated before the build, so that a
# missing cargo-about stops the script early.
NOTICES="${OUT_DIR}/THIRD-PARTY-NOTICES.txt"
"${ROOT_DIR}/scripts/third-party-notices.sh" "$NOTICES"

# Fails if the binary needs glibc symbol versions newer than the baseline, so a newer
# build host can never silently raise the minimum glibc a release requires.
check_glibc_floor() {
    local bin="$1"
    local baseline="$2"
    local required
    if ! command -v objdump >/dev/null 2>&1; then
        echo "objdump (binutils) is required to verify the glibc floor of ${bin}" >&2
        exit 1
    fi
    required="$(objdump -T "$bin" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/^GLIBC_//' | sort -uV | tail -n 1 || true)"
    if [[ -z "$required" ]]; then
        echo "Could not read glibc symbol versions from ${bin}" >&2
        exit 1
    fi
    if [[ "$(printf '%s\n%s\n' "$required" "$baseline" | sort -V | tail -n 1)" != "$baseline" ]]; then
        echo "${bin} requires GLIBC_${required}, newer than the GLIBC_${baseline} baseline" >&2
        exit 1
    fi
    echo "glibc floor OK: ${bin} requires at most GLIBC_${required} (baseline ${baseline})"
}

# Part 3 of THIRD-PARTY-NOTICES.txt names the AppImage runtime build by its commit. appimagetool
# downloads the runtime it prepends, so fail if that runtime reports a different commit.
check_appimage_runtime() {
    local appimage="$1"
    local notices="$2"
    local pattern='https://github.com/AppImage/type2-runtime/commit/[0-9a-f]+'
    local expected actual shoff shentsize shnum
    expected="$(grep -o -E -m 1 "$pattern" "$notices" | head -n 1 || true)"
    # The runtime is the ELF64 executable at the start of the AppImage. It ends with its section
    # header table, which is how the runtime itself finds the appended file system image.
    if [[ "$(od -An -t x1 -N 6 "$appimage" | tr -d ' \n')" != "7f454c460201" ]]; then
        echo "${appimage} does not start with a 64-bit little-endian ELF runtime" >&2
        exit 1
    fi
    shoff="$(od -An -t u8 -j 40 -N 8 "$appimage" | tr -d ' \n')"
    shentsize="$(od -An -t u2 -j 58 -N 2 "$appimage" | tr -d ' \n')"
    shnum="$(od -An -t u2 -j 60 -N 2 "$appimage" | tr -d ' \n')"
    actual="$(head -c "$((shoff + shentsize * shnum))" "$appimage" | grep -a -o -E "$pattern" | head -n 1 || true)"
    if [[ -z "$expected" || "$actual" != "$expected" ]]; then
        echo "The AppImage runtime reports '${actual:-no commit}', but THIRD-PARTY-NOTICES.txt names '${expected:-no commit}'." >&2
        echo "Check the runtime's components and versions, then update Part 3 of packaging/licenses/THIRD-PARTY-NOTICES.hbs." >&2
        exit 1
    fi
    echo "AppImage runtime matches the notices: ${actual}"
}

if [[ -z "$BINARY_PATH" ]]; then
    if [[ -n "$GLIBC_BASELINE" ]]; then
        # Link against an old glibc baseline regardless of the build host's glibc.
        # Requires cargo-zigbuild + Zig: pip install --require-hashes -r scripts/requirements-release-linux.txt
        if ! command -v cargo-zigbuild >/dev/null 2>&1; then
            echo "--glibc requires cargo-zigbuild and Zig (see scripts/requirements-release-linux.txt)" >&2
            exit 1
        fi
        cargo zigbuild --locked --release -p nybble-app --target "x86_64-unknown-linux-gnu.${GLIBC_BASELINE}"
        BINARY_PATH="${TARGET_DIR}/x86_64-unknown-linux-gnu/release/nybble"
    else
        cargo build --locked --release -p nybble-app
        BINARY_PATH="${TARGET_DIR}/release/nybble"
    fi
fi

if [[ -n "$GLIBC_BASELINE" ]]; then
    check_glibc_floor "$BINARY_PATH" "$GLIBC_BASELINE"
fi

if [[ ! -f "${ROOT_DIR}/packaging/icons/nybble-256.png" ]]; then
    python3 "${ROOT_DIR}/scripts/generate_icons.py"
fi

mkdir -p "$OUT_DIR"

write_sha256() {
    local dir="$1"
    local file="$2"
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "$dir" && sha256sum "$file" > "${file}.sha256")
    else
        (cd "$dir" && shasum -a 256 "$file" > "${file}.sha256")
    fi
}

# Gives a staged tarball tree fixed modes: 0755 for directories and the nybble binary, 0644 for
# every other file. Copies would otherwise carry the checkout's modes and the umask.
normalize_modes() {
    local dir="$1"
    find "$dir" -type d -exec chmod 0755 {} +
    find "$dir" -type f -exec chmod 0644 {} +
    chmod 0755 "${dir}/nybble"
}

# 1. Portable tar.gz bundle. All files sit in one top-level directory named after the archive, and
#    every member is owned by root (0/0), so extracting it, even as root into /opt or /usr/local,
#    never changes the owner or mode of the directory it is extracted into.
TAR_ROOT="nybble-v${VERSION}-${ARCH_TAG}"
TAR_PARENT="${OUT_DIR}/stage-linux-tar"
TAR_STAGE="${TAR_PARENT}/${TAR_ROOT}"
rm -rf "$TAR_PARENT"
mkdir -p \
    "${TAR_STAGE}/schemas" \
    "${TAR_STAGE}/share/applications" \
    "${TAR_STAGE}/share/metainfo" \
    "${TAR_STAGE}/share/icons/hicolor/256x256/apps" \
    "${TAR_STAGE}/share/icons/hicolor/scalable/apps"
cp "$BINARY_PATH" "${TAR_STAGE}/nybble"
cp "${ROOT_DIR}/schemas/"*.toml "${TAR_STAGE}/schemas/"
cp "${ROOT_DIR}/packaging/linux/io.github.spiritual_labs.Nybble.desktop" "${TAR_STAGE}/share/applications/"
cp "${ROOT_DIR}/packaging/linux/io.github.spiritual_labs.Nybble.metainfo.xml" "${TAR_STAGE}/share/metainfo/"
cp "${ROOT_DIR}/packaging/icons/nybble-256.png" "${TAR_STAGE}/share/icons/hicolor/256x256/apps/io.github.spiritual_labs.Nybble.png"
cp "${ROOT_DIR}/packaging/icons/nybble.svg" "${TAR_STAGE}/share/icons/hicolor/scalable/apps/io.github.spiritual_labs.Nybble.svg"
cp "${ROOT_DIR}/LICENSE-MIT" "${ROOT_DIR}/LICENSE-APACHE" "$NOTICES" "${ROOT_DIR}/README.md" "${TAR_STAGE}/"
normalize_modes "$TAR_STAGE"

TAR_NAME="${TAR_ROOT}.tar.gz"
tar --owner=0 --group=0 --numeric-owner -C "$TAR_PARENT" -czf "${OUT_DIR}/${TAR_NAME}" "$TAR_ROOT"
write_sha256 "$OUT_DIR" "$TAR_NAME"
rm -rf "$TAR_PARENT"

# 2. AppDir + optional AppImage
APPDIR="${OUT_DIR}/Nybble.AppDir"
rm -rf "$APPDIR"
mkdir -p \
    "${APPDIR}/usr/bin" \
    "${APPDIR}/usr/share/nybble/schemas" \
    "${APPDIR}/usr/share/applications" \
    "${APPDIR}/usr/share/metainfo" \
    "${APPDIR}/usr/share/icons/hicolor/256x256/apps" \
    "${APPDIR}/usr/share/icons/hicolor/scalable/apps" \
    "${APPDIR}/usr/share/doc/nybble"

cp "$BINARY_PATH" "${APPDIR}/usr/bin/nybble"
chmod +x "${APPDIR}/usr/bin/nybble"
cp "${ROOT_DIR}/LICENSE-MIT" "${ROOT_DIR}/LICENSE-APACHE" "$NOTICES" "${APPDIR}/usr/share/doc/nybble/"
cp "${ROOT_DIR}/schemas/"*.toml "${APPDIR}/usr/share/nybble/schemas/"
cp "${ROOT_DIR}/packaging/linux/io.github.spiritual_labs.Nybble.desktop" "${APPDIR}/io.github.spiritual_labs.Nybble.desktop"
cp "${ROOT_DIR}/packaging/linux/io.github.spiritual_labs.Nybble.desktop" "${APPDIR}/usr/share/applications/"
cp "${ROOT_DIR}/packaging/linux/io.github.spiritual_labs.Nybble.metainfo.xml" "${APPDIR}/usr/share/metainfo/"
cp "${ROOT_DIR}/packaging/icons/nybble-256.png" "${APPDIR}/io.github.spiritual_labs.Nybble.png"
cp "${ROOT_DIR}/packaging/icons/nybble-256.png" "${APPDIR}/usr/share/icons/hicolor/256x256/apps/io.github.spiritual_labs.Nybble.png"
cp "${ROOT_DIR}/packaging/icons/nybble.svg" "${APPDIR}/usr/share/icons/hicolor/scalable/apps/io.github.spiritual_labs.Nybble.svg"

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "$0")")"
exec "${HERE}/usr/bin/nybble" "$@"
EOF
# The AppDir becomes the AppImage's file system: give it the same modes as the tarball,
# whatever the umask.
find "$APPDIR" -type d -exec chmod 0755 {} +
find "$APPDIR" -type f -exec chmod 0644 {} +
chmod 0755 "${APPDIR}/AppRun" "${APPDIR}/usr/bin/nybble"

if command -v appimagetool >/dev/null 2>&1; then
    APPIMAGE_NAME="nybble-v${VERSION}-x86_64.AppImage"
    APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 appimagetool "$APPDIR" "${OUT_DIR}/${APPIMAGE_NAME}"
    check_appimage_runtime "${OUT_DIR}/${APPIMAGE_NAME}" "$NOTICES"
    write_sha256 "$OUT_DIR" "$APPIMAGE_NAME"
else
    echo "appimagetool not found; prepared ${APPDIR} alongside ${TAR_NAME}"
fi
