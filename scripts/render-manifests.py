#!/usr/bin/env python3
"""Validates packaging configs/manifests and renders release package manager manifests."""

from __future__ import annotations

import argparse
import configparser
import json
import re
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGING = ROOT / "packaging"
MANIFESTS = PACKAGING / "manifests"


def check_packaging() -> None:
    errors: list[str] = []

    # 1. Verify expected icons exist and are non-empty
    for rel in (
        "icons/nybble.svg",
        "icons/nybble-256.png",
        "icons/nybble-512.png",
        "icons/nybble.ico",
        "icons/nybble.icns",
    ):
        p = PACKAGING / rel
        if not p.is_file() or p.stat().st_size == 0:
            errors.append(f"Missing or empty icon asset: {p}")

    # 1b. Verify binary magic & headers for icon assets
    for name, expected_dims in (("icons/nybble-256.png", (256, 256)), ("icons/nybble-512.png", (512, 512))):
        p = PACKAGING / name
        if p.is_file():
            raw = p.read_bytes()
            if len(raw) < 24 or not raw.startswith(b"\x89PNG\r\n\x1a\n") or raw[12:16] != b"IHDR":
                errors.append(f"Invalid PNG header in {p}")
            else:
                dims = struct.unpack(">II", raw[16:24])
                if dims != expected_dims:
                    errors.append(f"Unexpected PNG dimensions in {p}: {dims} != {expected_dims}")

    ico_path = PACKAGING / "icons" / "nybble.ico"
    if ico_path.is_file():
        raw = ico_path.read_bytes()
        if len(raw) < 6 or not raw.startswith(b"\x00\x00\x01\x00"):
            errors.append(f"Invalid ICO header in {ico_path}")
        else:
            count = struct.unpack_from("<H", raw, 4)[0]
            if count < 4:
                errors.append(f"Expected >= 4 images in {ico_path}, found {count}")

    icns_path = PACKAGING / "icons" / "nybble.icns"
    if icns_path.is_file():
        raw = icns_path.read_bytes()
        if len(raw) < 4 or not raw.startswith(b"icns"):
            errors.append(f"Invalid ICNS magic in {icns_path}")

    # 2. Parse XML configs
    parsed_xml: dict[str, ET.Element] = {}
    for rel in (
        "icons/nybble.svg",
        "macos/Info.plist.template",
        "linux/io.github.spiritual_labs.Nybble.metainfo.xml",
        "windows/nybble.wxs",
    ):
        p = PACKAGING / rel
        try:
            parsed_xml[rel] = ET.parse(p).getroot()
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Invalid XML in {p}: {exc}")

    # 2b. Validate WiX v4 MSI semantics
    if "windows/nybble.wxs" in parsed_xml:
        wxs_root = parsed_xml["windows/nybble.wxs"]
        wxs_ns = "{http://wixtoolset.org/schemas/v4/wxs}"
        for icon_el in wxs_root.iter(f"{wxs_ns}Icon"):
            icon_id = icon_el.attrib.get("Id", "")
            if not icon_id.endswith(".ico"):
                errors.append(f"WiX <Icon Id='{icon_id}'> must end with '.ico'")
        for sc_el in wxs_root.iter(f"{wxs_ns}Shortcut"):
            if sc_el.attrib.get("Advertise") == "no" and not sc_el.attrib.get("Target"):
                errors.append(f"WiX non-advertised <Shortcut Id='{sc_el.attrib.get('Id', '')}'> missing Target")
        pkg_el = wxs_root.find(f"{wxs_ns}Package")
        if pkg_el is not None and pkg_el.attrib.get("Scope") == "perMachine":
            for reg_el in wxs_root.iter(f"{wxs_ns}RegistryValue"):
                if reg_el.attrib.get("Root") == "HKCU":
                    errors.append("WiX perMachine <Package> must not contain HKCU <RegistryValue>")

    # 2c. Validate macOS Info.plist template placeholders
    plist_tpl = PACKAGING / "macos" / "Info.plist.template"
    if plist_tpl.is_file():
        pt = plist_tpl.read_text(encoding="utf-8")
        for tok in ("@VERSION@", "@BUNDLE_VERSION@"):
            if tok not in pt:
                errors.append(f"macOS Info.plist.template missing required token '{tok}'")

    # 3. Validate Freedesktop .desktop file
    desktop = PACKAGING / "linux" / "io.github.spiritual_labs.Nybble.desktop"
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(desktop, encoding="utf-8")
    if "Desktop Entry" not in cp:
        errors.append(f"Missing [Desktop Entry] section in {desktop}")
    else:
        entry = cp["Desktop Entry"]
        for key in ("Type", "Name", "Exec", "Icon", "Categories"):
            if not entry.get(key):
                errors.append(f"Missing '{key}' in {desktop}")

    # 4. Validate Scoop JSON
    scoop = MANIFESTS / "scoop" / "nybble.json"
    try:
        data = json.loads(scoop.read_text(encoding="utf-8"))
        for key in ("version", "homepage", "license", "architecture", "bin", "autoupdate"):
            if key not in data:
                errors.append(f"Missing key '{key}' in {scoop}")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"Invalid JSON in {scoop}: {exc}")

    # 5. Validate Homebrew, WinGet, AUR, and Flathub templates
    url_manifest_files = [
        MANIFESTS / "homebrew" / "nybble.rb",
        MANIFESTS / "homebrew" / "nybble-cask.rb",
        MANIFESTS / "winget" / "SpiritualLabs.Nybble.installer.yaml",
        MANIFESTS / "winget" / "SpiritualLabs.Nybble.locale.en-US.yaml",
        MANIFESTS / "aur" / "PKGBUILD",
        MANIFESTS / "flathub" / "io.github.spiritual_labs.Nybble.yml",
    ]
    for p in url_manifest_files:
        if not p.is_file():
            errors.append(f"Missing manifest template: {p}")
            continue
        text = p.read_text(encoding="utf-8")
        if "spiritual-labs/nybble" not in text:
            errors.append(f"Manifest {p} does not reference spiritual-labs/nybble")

    winget_ver = MANIFESTS / "winget" / "SpiritualLabs.Nybble.yaml"
    if not winget_ver.is_file():
        errors.append(f"Missing manifest template: {winget_ver}")
    else:
        wt = winget_ver.read_text(encoding="utf-8")
        if "PackageIdentifier: SpiritualLabs.Nybble" not in wt or "@VERSION@" not in wt:
            errors.append(f"WinGet version manifest {winget_ver} missing expected metadata")

    # 6. Ensure zero stale nybble-hex references remain in packaging/manifests/scripts/CI/Cargo.toml
    scan_paths = (
        list(PACKAGING.rglob("*"))
        + list((ROOT / "scripts").rglob("*"))
        + [ROOT / "Cargo.toml", ROOT / "README.md", ROOT / ".github" / "workflows" / "ci.yml"]
    )
    allowed_suffixes = {
        ".toml",
        ".md",
        ".rb",
        ".yaml",
        ".yml",
        ".json",
        ".xml",
        ".svg",
        ".wxs",
        ".template",
        ".desktop",
        ".rc",
        ".sh",
        ".ps1",
        ".py",
        "",
    }
    self_path = Path(__file__).resolve()
    for p in scan_paths:
        if p.resolve() == self_path:
            continue
        if p.is_file() and p.suffix in allowed_suffixes:
            content = p.read_text(encoding="utf-8", errors="ignore")
            if "nybble-hex" in content:
                errors.append(f"Stale 'nybble-hex' reference found in {p}")

    # 7. End-to-end strict dry-run manifest render check
    if not errors:
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                sums_file = tmp_path / "SHA256SUMS.txt"
                out_dir = tmp_path / "rendered"
                synthetic = "\n".join(
                    [
                        f"{'a' * 64}  nybble-v0.9.0-universal-macos.tar.gz",
                        f"{'b' * 64}  Nybble-v0.9.0-universal-macos.dmg",
                        f"{'c' * 64}  nybble-v0.9.0-x86_64-linux.tar.gz",
                        f"{'d' * 64}  nybble-v0.9.0-x86_64-windows.zip",
                        f"{'e' * 64}  nybble-v0.9.0-x86_64.msi",
                    ]
                )
                sums_file.write_text(synthetic + "\n", encoding="utf-8")
                render_manifests("0.9.0", sums_file, out_dir, strict=True, quiet=True)

                for rendered in out_dir.rglob("*"):
                    if not rendered.is_file():
                        continue
                    txt = rendered.read_text(encoding="utf-8")
                    leftover = re.findall(r"@[A-Z0-9_]+@", txt)
                    if leftover or "PENDING_" in txt:
                        errors.append(f"Unreplaced token in strict render {rendered}: {leftover}")

                scoop_out = json.loads((out_dir / "scoop" / "nybble.json").read_text(encoding="utf-8"))
                scoop_hash = scoop_out.get("architecture", {}).get("64bit", {}).get("hash", "")
                if not re.fullmatch(r"[0-9a-f]{64}", scoop_hash):
                    errors.append(f"Invalid rendered Scoop 64-bit hash: {scoop_hash}")

                winget_out = (out_dir / "winget" / "SpiritualLabs.Nybble.installer.yaml").read_text(encoding="utf-8")
                sha_lines = re.findall(r"InstallerSha256:\s*(\S+)", winget_out)
                if len(sha_lines) != 2 or any(not re.fullmatch(r"[0-9A-F]{64}", h) for h in sha_lines):
                    errors.append(f"Invalid rendered WinGet InstallerSha256 entries: {sha_lines}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Strict dry-run manifest render failed: {exc}")

    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)

    print("PACKAGING CHECK PASS: icons, XML/WiX/JSON/desktop assets, and strict manifest render validated.")


def parse_checksums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
        if m:
            sums[Path(m.group(2).strip()).name] = m.group(1).lower()
    return sums


def render_manifests(version: str, checksums_path: Path | None, out_dir: Path, strict: bool, quiet: bool = False) -> None:
    version = version.lstrip("v")
    sums = parse_checksums(checksums_path) if checksums_path else {}

    def lookup(candidates: list[str], default: str) -> str:
        for name in candidates:
            if name in sums:
                return sums[name]
        if strict:
            raise ValueError(f"Missing required checksum for any of: {candidates}")
        return default

    replacements = {
        "@VERSION@": version,
        "@SHA256_MACOS_TAR@": lookup(
            [f"nybble-v{version}-universal-macos.tar.gz", f"nybble-v{version}-aarch64-macos.tar.gz", f"nybble-v{version}-x86_64-macos.tar.gz"],
            "PENDING_MACOS_TAR_SHA256",
        ),
        "@SHA256_MACOS_DMG@": lookup(
            [f"Nybble-v{version}-universal-macos.dmg", f"Nybble-v{version}-aarch64-macos.dmg", f"Nybble-v{version}-x86_64-macos.dmg"],
            "PENDING_MACOS_DMG_SHA256",
        ),
        "@SHA256_LINUX_TAR@": lookup(
            [f"nybble-v{version}-x86_64-linux.tar.gz"],
            "PENDING_LINUX_TAR_SHA256",
        ),
        "@SHA256_WINDOWS_ZIP@": lookup(
            [f"nybble-v{version}-x86_64-windows.zip"],
            "PENDING_WINDOWS_ZIP_SHA256",
        ),
        "@SHA256_WINDOWS_MSI@": lookup(
            [f"nybble-v{version}-x86_64.msi"],
            "PENDING_WINDOWS_MSI_SHA256",
        ),
    }
    replacements["@SHA256_WINDOWS_ZIP_UPPER@"] = replacements["@SHA256_WINDOWS_ZIP@"].upper()
    replacements["@SHA256_WINDOWS_MSI_UPPER@"] = replacements["@SHA256_WINDOWS_MSI@"].upper()

    count = 0
    for src in MANIFESTS.rglob("*"):
        if not src.is_file():
            continue
        rel = src.relative_to(MANIFESTS)
        dst = out_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        content = src.read_text(encoding="utf-8")
        for tok, val in replacements.items():
            content = content.replace(tok, val)
        dst.write_text(content, encoding="utf-8")
        count += 1

    if not quiet:
        print(f"Rendered {count} package manifest(s) for v{version} into {out_dir}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate and render Nybble packaging manifests.")
    parser.add_argument("--check", action="store_true", help="Validate packaging configs and manifest templates.")
    parser.add_argument("--version", help="Release version (e.g., 0.9.0).")
    parser.add_argument("--checksums", type=Path, help="Path to SHA256SUMS.txt file.")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "dist" / "manifests", help="Output directory for rendered manifests.")
    parser.add_argument("--strict", action="store_true", help="Fail if any release artifact checksum is missing.")
    args = parser.parse_args()

    if args.check:
        check_packaging()
    if args.version:
        render_manifests(args.version, args.checksums, args.out_dir, args.strict)
    if not args.check and not args.version:
        parser.print_help()
        sys.exit(2)


if __name__ == "__main__":
    main()
