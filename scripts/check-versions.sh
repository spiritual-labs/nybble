#!/usr/bin/env bash
# Checks that the release version agrees everywhere it is written down. See RELEASING.md.
#
# Usage:
#   scripts/check-versions.sh               # pull requests and pushes
#   scripts/check-versions.sh --tag v1.2.3  # release tags
#
# Always checked:
#   - The [workspace.package] version in Cargo.toml is a SemVer version, and every
#     crates/*/Cargo.toml inherits it (version.workspace = true) or repeats it.
#   - Every packaging/windows/*.rc with a VERSIONINFO resource: FILEVERSION and
#     PRODUCTVERSION are MAJOR,MINOR,PATCH,0 and the "FileVersion" and "ProductVersion"
#     strings are the full version (prerelease suffix included).
#   - The newest <release> in the AppStream metainfo is not newer than Cargo.toml.
# With --tag:
#   - The tag is "v" followed by the Cargo.toml version.
#   - For a stable tag, the newest metainfo <release> is that version. A prerelease tag
#     (v1.2.3-rc.1) needs no metainfo entry of its own, but may have one.
#
# The release jobs run this on macOS, Linux and Windows (Git Bash), so it sticks to
# bash 3.2 and POSIX awk. It reads Cargo.toml, the .rc files and the metainfo whatever
# their line endings, but bash cannot run a copy of this script that has CRLF line
# endings, as Git on Windows may check it out: there, run a copy with the carriage
# returns removed (the release job in .github/workflows/ci.yml does).

set -euo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
METAINFO_REL="packaging/linux/io.github.spiritual_labs.Nybble.metainfo.xml"

SEMVER_RE='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'

usage() {
    cat <<'EOF'
Usage: scripts/check-versions.sh [--tag vX.Y.Z]

Checks that Cargo.toml, packaging/windows/*.rc and the AppStream metainfo agree on the
release version. With --tag, also checks that the tag matches it.
EOF
}

ERRORS=0
fail() {
    ERRORS=$((ERRORS + 1))
    if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
        printf '::error::%s\n' "$*"
    else
        printf 'error: %s\n' "$*" >&2
    fi
}

is_semver() {
    [[ "$1" =~ $SEMVER_RE ]]
}

is_number() {
    case "$1" in
        '' | *[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

# Prints -1, 0 or 1 as SemVer 2.0.0 precedence orders $1 against $2. Build metadata is
# ignored. Both arguments must be valid SemVer versions.
semver_cmp() {
    local a="${1%%+*}" b="${2%%+*}"
    local a_core="${a%%-*}" b_core="${b%%-*}" a_pre="" b_pre="" x y
    if [[ "$a" == *-* ]]; then a_pre="${a#*-}"; fi
    if [[ "$b" == *-* ]]; then b_pre="${b#*-}"; fi

    for _ in major minor patch; do
        x="${a_core%%.*}"
        y="${b_core%%.*}"
        a_core="${a_core#*.}"
        b_core="${b_core#*.}"
        if ((x < y)); then echo -1; return; fi
        if ((x > y)); then echo 1; return; fi
    done

    # A version without a prerelease suffix ranks above any prerelease of it.
    if [[ -z "$a_pre" && -z "$b_pre" ]]; then echo 0; return; fi
    if [[ -z "$a_pre" ]]; then echo 1; return; fi
    if [[ -z "$b_pre" ]]; then echo -1; return; fi

    while :; do
        if [[ -z "$a_pre" && -z "$b_pre" ]]; then echo 0; return; fi
        if [[ -z "$a_pre" ]]; then echo -1; return; fi
        if [[ -z "$b_pre" ]]; then echo 1; return; fi
        x="${a_pre%%.*}"
        y="${b_pre%%.*}"
        if [[ "$a_pre" == *.* ]]; then a_pre="${a_pre#*.}"; else a_pre=""; fi
        if [[ "$b_pre" == *.* ]]; then b_pre="${b_pre#*.}"; else b_pre=""; fi
        if [[ "$x" == "$y" ]]; then continue; fi
        if is_number "$x" && is_number "$y"; then
            if ((x < y)); then echo -1; else echo 1; fi
        elif is_number "$x"; then
            echo -1 # numeric identifiers rank below alphanumeric ones
        elif is_number "$y"; then
            echo 1
        elif [[ "$x" < "$y" ]]; then
            echo -1
        else
            echo 1
        fi
        return
    done
}

# Prints the string value of KEY in [SECTION] of a TOML file, "?" if it is not a plain
# string, or nothing if the key is missing.
toml_string() {
    awk -v section="$2" -v key="$3" -v sq="'" '
        { sub(/\r$/, "") }
        /^[ \t]*\[/ {
            current = $0
            sub(/#.*$/, "", current)
            gsub(/[ \t]/, "", current)
            gsub(/\[/, "", current)
            gsub(/\]/, "", current)
            next
        }
        current == section && $0 ~ ("^[ \t]*" key "[ \t]*=") {
            value = $0
            sub(/^[^=]*=[ \t]*/, "", value)
            q = substr(value, 1, 1)
            if (q != "\"" && q != sq) { print "?"; exit }
            value = substr(value, 2)
            end = index(value, q)
            if (end == 0) { print "?"; exit }
            print substr(value, 1, end - 1)
            exit
        }
    ' "$1"
}

# Prints "workspace" if a crate manifest inherits its [package] version from the
# workspace, otherwise its version string ("?" if unreadable), or nothing if unset.
crate_version() {
    awk -v sq="'" '
        { sub(/\r$/, "") }
        /^[ \t]*\[/ {
            current = $0
            sub(/#.*$/, "", current)
            gsub(/[ \t]/, "", current)
            gsub(/\[/, "", current)
            gsub(/\]/, "", current)
            next
        }
        current == "package" && /^[ \t]*version[ \t]*[.=]/ {
            line = $0
            sub(/#.*$/, "", line)
            gsub(/[ \t]/, "", line)
            if (line == "version.workspace=true" || line ~ /^version=\{.*workspace=true.*\}$/) {
                print "workspace"
                exit
            }
            sub(/^version=/, "", line)
            q = substr(line, 1, 1)
            if ((q == "\"" || q == sq) && substr(line, length(line), 1) == q) {
                print substr(line, 2, length(line) - 2)
            } else {
                print "?"
            }
            exit
        }
    ' "$1"
}

# Prints "KIND<TAB>VALUE" for every FILEVERSION and PRODUCTVERSION statement and every
# "FileVersion" and "ProductVersion" string in a Windows resource script.
rc_versions() {
    awk '
        { sub(/\r$/, "") }
        /^[ \t]*(FILEVERSION|PRODUCTVERSION)[ \t]/ {
            line = $0
            sub(/^[ \t]+/, "", line)
            kind = line
            sub(/[ \t].*$/, "", kind)
            value = line
            sub(/^[A-Z]+[ \t]+/, "", value)
            gsub(/[ \t]/, "", value)
            sub(/\/\/.*$/, "", value)
            print kind "\t" value
            next
        }
        /^[ \t]*VALUE[ \t]*"(FileVersion|ProductVersion)"/ {
            n = split($0, part, "\"")
            value = (n >= 5) ? part[4] : ""
            sub(/\\0$/, "", value)
            print part[2] "\t" value
        }
    ' "$1"
}

# Prints the version attribute of every <release> element in an AppStream metainfo file,
# one per line (an empty line for a <release> without one). Comments are skipped.
metainfo_releases() {
    awk -v sq="'" '
        {
            sub(/\r$/, "")
            text = text " " $0
        }
        END {
            s = text
            gsub(/\t/, " ", s)
            gsub(sq, "\"", s)
            while ((i = index(s, "<!--")) > 0) {
                rest = substr(s, i + 4)
                j = index(rest, "-->")
                if (j == 0) { s = substr(s, 1, i - 1); break }
                s = substr(s, 1, i - 1) substr(rest, j + 3)
            }
            n = split(s, element, "<")
            for (k = 2; k <= n; k++) {
                e = element[k]
                if (e !~ /^release[ \/>]/) continue
                if (match(e, / version *= *"[^"]*"/)) {
                    v = substr(e, RSTART, RLENGTH)
                    sub(/^[^"]*"/, "", v)
                    sub(/"$/, "", v)
                    print v
                } else {
                    print ""
                }
            }
        }
    ' "$1"
}

TAG=""
TAG_MODE=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag)
            if [[ $# -lt 2 ]]; then
                echo "--tag needs a value" >&2
                exit 2
            fi
            TAG="$2"
            TAG_MODE=1
            shift 2
            ;;
        --tag=*)
            TAG="${1#--tag=}"
            TAG_MODE=1
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

# --- Cargo.toml ------------------------------------------------------------------------

VERSION="$(toml_string "$ROOT_DIR/Cargo.toml" workspace.package version)"
if [[ -z "$VERSION" || "$VERSION" == "?" ]]; then
    fail "Cargo.toml: could not read a version = \"...\" string from [workspace.package]"
    exit 1
fi
if ! is_semver "$VERSION"; then
    fail "Cargo.toml: [workspace.package] version \"$VERSION\" is not a SemVer version"
    exit 1
fi

CRATES=0
for manifest in "$ROOT_DIR"/crates/*/Cargo.toml; do
    [[ -f "$manifest" ]] || continue
    CRATES=$((CRATES + 1))
    rel="${manifest#"$ROOT_DIR"/}"
    crate_ver="$(crate_version "$manifest")"
    if [[ "$crate_ver" != "workspace" && "$crate_ver" != "$VERSION" ]]; then
        fail "$rel: [package] version is ${crate_ver:-missing}; use version.workspace = true so it follows Cargo.toml ($VERSION)"
    fi
done
if [[ "$CRATES" -eq 0 ]]; then
    fail "no crates/*/Cargo.toml found"
fi

# --- Release tag -----------------------------------------------------------------------

# Everything below is compared with EXPECTED: the tag's version for a release tag, so a
# tag run lists every file that still needs bumping, and Cargo.toml's version otherwise.
EXPECTED="$VERSION"
EXPECTED_FROM="Cargo.toml"
PRERELEASE=0
if [[ "$TAG_MODE" -eq 1 ]]; then
    TAG="${TAG#refs/tags/}"
    TAG_VERSION="${TAG#v}"
    if [[ "$TAG" != v* ]] || ! is_semver "$TAG_VERSION"; then
        fail "tag \"$TAG\" is not a release tag: use v followed by a SemVer version (v1.2.3, v1.2.3-rc.1)"
    else
        EXPECTED="$TAG_VERSION"
        EXPECTED_FROM="tag $TAG"
        if [[ "$TAG_VERSION" != "$VERSION" ]]; then
            fail "Cargo.toml: [workspace.package] version is $VERSION, but the tag is $TAG (see RELEASING.md)"
        fi
    fi
fi
if [[ "${EXPECTED%%+*}" == *-* ]]; then
    PRERELEASE=1
fi

CORE="${EXPECTED%%+*}"
CORE="${CORE%%-*}"
MAJOR="${CORE%%.*}"
MINOR="${CORE#*.}"
MINOR="${MINOR%%.*}"
PATCH="${CORE##*.}"
RC_NUMERIC="${MAJOR},${MINOR},${PATCH},0"

# --- Windows resource scripts ----------------------------------------------------------

if [[ ! -f "$ROOT_DIR/packaging/windows/nybble.rc" ]]; then
    fail "packaging/windows/nybble.rc is missing"
fi
if [[ ${#MAJOR} -gt 5 || ${#MINOR} -gt 5 || ${#PATCH} -gt 5 ]] ||
    ((MAJOR > 65535 || MINOR > 65535 || PATCH > 65535)); then
    fail "version $EXPECTED ($EXPECTED_FROM) does not fit a Windows VERSIONINFO (each part must be <= 65535)"
fi

RC_FILES=0
for rc in "$ROOT_DIR"/packaging/windows/*.rc; do
    [[ -f "$rc" ]] || continue
    grep -q 'VERSIONINFO' "$rc" || continue
    RC_FILES=$((RC_FILES + 1))
    rel="${rc#"$ROOT_DIR"/}"
    seen=" "
    while IFS=$'\t' read -r kind value; do
        [[ -n "$kind" ]] || continue
        seen="${seen}${kind} "
        case "$kind" in
            FILEVERSION | PRODUCTVERSION)
                if [[ "$value" != "$RC_NUMERIC" ]]; then
                    fail "$rel: $kind is $value, expected $RC_NUMERIC for $EXPECTED ($EXPECTED_FROM)"
                fi
                ;;
            FileVersion | ProductVersion)
                if [[ "$value" != "$EXPECTED" ]]; then
                    fail "$rel: \"$kind\" is \"$value\", expected \"$EXPECTED\" ($EXPECTED_FROM)"
                fi
                ;;
        esac
    done <<EOF
$(rc_versions "$rc")
EOF
    for kind in FILEVERSION PRODUCTVERSION FileVersion ProductVersion; do
        if [[ "$seen" != *" $kind "* ]]; then
            fail "$rel: no $kind found in its VERSIONINFO resource"
        fi
    done
done
if [[ "$RC_FILES" -eq 0 ]]; then
    fail "no VERSIONINFO resource found in packaging/windows/*.rc"
fi

# --- AppStream metainfo ----------------------------------------------------------------

NEWEST=""
METAINFO="$ROOT_DIR/$METAINFO_REL"
if [[ ! -f "$METAINFO" ]]; then
    fail "$METAINFO_REL is missing"
else
    RELEASES="$(metainfo_releases "$METAINFO")"
    if [[ -z "$RELEASES" ]]; then
        fail "$METAINFO_REL: no <release> entries found"
    else
        while IFS= read -r release; do
            if [[ -z "$release" ]]; then
                fail "$METAINFO_REL: a <release> has no version attribute"
            elif ! is_semver "$release"; then
                fail "$METAINFO_REL: <release version=\"$release\"> is not a SemVer version"
            elif [[ -z "$NEWEST" || "$(semver_cmp "$release" "$NEWEST")" == 1 ]]; then
                NEWEST="$release"
            fi
        done <<EOF
$RELEASES
EOF
    fi
    if [[ -n "$NEWEST" ]]; then
        if [[ "$(semver_cmp "$NEWEST" "$EXPECTED")" == 1 ]]; then
            fail "$METAINFO_REL: newest <release> $NEWEST is newer than $EXPECTED ($EXPECTED_FROM)"
        elif [[ "$TAG_MODE" -eq 1 && "$PRERELEASE" -eq 0 && "$(semver_cmp "$NEWEST" "$EXPECTED")" != 0 ]]; then
            # A stable release needs its own entry; a prerelease may have one but need not.
            fail "$METAINFO_REL: newest <release> is $NEWEST; add <release version=\"$EXPECTED\" date=\"YYYY-MM-DD\"/> at the top of <releases>"
        fi
    fi
fi

if [[ "$ERRORS" -gt 0 ]]; then
    echo "Version check failed with $ERRORS error(s); see RELEASING.md." >&2
    exit 1
fi

summary="Versions agree: Cargo.toml $VERSION, $RC_FILES Windows resource script(s) ($RC_NUMERIC), newest metainfo release $NEWEST"
if [[ "$TAG_MODE" -eq 1 ]]; then
    summary="$summary, tag $TAG"
fi
echo "$summary"
