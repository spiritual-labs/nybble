# Releasing Nybble

Releases are cut from `main` by pushing a `vX.Y.Z` tag. CI builds the packages, checks them and
publishes the GitHub Release; nothing is built or uploaded by hand.

Versions follow [Semantic Versioning](https://semver.org/). A prerelease carries a suffix, such as
`v1.0.0-rc.1`. Do not put build metadata (`+...`) in release tags.

## 1. Bump the version

The version is written down in four places. [`scripts/check-versions.sh`](scripts/check-versions.sh)
checks that `Cargo.toml`, the Windows resource script and the AppStream metainfo agree: CI runs it on
every pull request, and against the tag when a release is built. A `Cargo.lock` that still has the
old version fails CI's `--locked` builds.

| File | Change |
| :--- | :--- |
| [`Cargo.toml`](Cargo.toml) | `version` in `[workspace.package]`. The crates inherit it (`version.workspace = true`), and `nybble --version` reports it. |
| [`Cargo.lock`](Cargo.lock) | Run `cargo update --workspace`; only the `nybble-core`, `nybble-formats` and `nybble-app` entries change. |
| [`packaging/windows/nybble.rc`](packaging/windows/nybble.rc) | `FILEVERSION` and `PRODUCTVERSION` as `X,Y,Z,0`, and the `"FileVersion"` and `"ProductVersion"` strings as `X.Y.Z`. For a prerelease the numbers stay `X,Y,Z,0` and the strings carry the full version (`1.0.0-rc.1`). |
| [`packaging/linux/io.github.spiritual_labs.Nybble.metainfo.xml`](packaging/linux/io.github.spiritual_labs.Nybble.metainfo.xml) | Add a `<release version="X.Y.Z" date="YYYY-MM-DD">` entry with a short `<description>` of the release notes as the first entry of `<releases>` (newest first). Required for a stable release. Do not add entries for prereleases: AppStream sorts `1.0.0-rc.1` after `1.0.0`, so `appstreamcli validate` rejects such a list, and `check-versions.sh` rejects AppStream's `1.0.0~rc.1` spelling. |

## 2. Update the changelog

In [`CHANGELOG.md`](CHANGELOG.md), rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`, start a new
empty `## [Unreleased]` section above it, and update the links at the bottom:

```markdown
[Unreleased]: https://github.com/spiritual-labs/nybble/compare/vX.Y.Z...HEAD
[X.Y.Z]: https://github.com/spiritual-labs/nybble/compare/vPREVIOUS...vX.Y.Z
```

When a new minor series starts, update the supported versions table in [`SECURITY.md`](SECURITY.md).

## 3. Check and merge

```bash
bash scripts/check-versions.sh --tag vX.Y.Z
appstreamcli validate --no-net packaging/linux/io.github.spiritual_labs.Nybble.metainfo.xml  # if installed
```

On Windows, run the script in Git Bash. [`.gitattributes`](.gitattributes) gives shell scripts LF line
endings, which bash needs, even with `core.autocrlf=true`. If your copy still has CRLF line endings
(for example in a checkout made before that rule), run a copy without the carriage returns, as CI does:

```bash
tr -d '\r' < scripts/check-versions.sh > scripts/check-versions.lf.sh
bash scripts/check-versions.lf.sh --tag vX.Y.Z; rm scripts/check-versions.lf.sh
```

Also run the checks from the [pre-PR checklist](CONTRIBUTING.md#pre-pr-verification-checklist). Open a
pull request with the version bump and merge it into `main` once CI is green.

## 4. Tag the release

Tag the merge commit on `main` and push the tag:

```bash
git switch main
git pull --ff-only
git tag -a vX.Y.Z -m "Nybble X.Y.Z"
git push origin vX.Y.Z
```

## 5. What CI does

The tag push runs [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

1. The usual checks run first: tests and lints on Linux, macOS and Windows, the MSRV check, packaging
   validation (which runs the version check against the tag), the dependency audit (`cargo deny --locked check`)
   and the headless renderer check. Packaging waits for all of them.
2. **Package** runs once per platform. Its first step runs `scripts/check-versions.sh --tag` and stops
   the job if the tag does not match the repository. It then builds the macOS `.dmg` and `.tar.gz`
   (signed with the Developer ID and notarized; a tag build fails if the Apple signing and
   notarization secrets are missing), the Linux `.tar.gz` and `.AppImage` (linked against glibc 2.28
   and smoke-tested on AlmaLinux 8) and the Windows `.zip` and `.msi`. Release builds use no
   dependency cache, and every artifact gets a `.sha256` file.

   The Linux job also checks that the AppImage runtime, which `appimagetool` downloads, is the build
   named in Part 3 of [`packaging/licenses/THIRD-PARTY-NOTICES.hbs`](packaging/licenses/THIRD-PARTY-NOTICES.hbs).
   `appimagetool` itself is pinned by release and SHA-256 checksum, while the AppImage runtime it
   fetches is still checked dynamically: when upstream publishes a new runtime, this check fails after
   the build. Update Part 3 (the runtime commit and the versions of its components) in a pull request,
   then tag again.
3. **Publish** checks every artifact against its `.sha256` file, writes `SHA256SUMS.txt` from the
   downloaded files, renders the package-manager manifests into
   `nybble-vX.Y.Z-package-manifests.tar.gz` (also listed in `SHA256SUMS.txt`) and creates the GitHub
   Release with generated release notes. Tags with a prerelease suffix become GitHub prereleases.

Pull requests, pushes to `main` and the weekly scheduled run never package or publish anything. A
manual run of the workflow (**Run workflow** on the Actions page) builds the packages for any branch or
tag and keeps them as workflow artifacts, but never publishes a release.

If the run fails before the GitHub Release exists, nothing was published: delete the tag
(`git push --delete origin vX.Y.Z` and `git tag -d vX.Y.Z`), fix `main`, and tag again. Once a release
is published, never move its tag or replace its assets. Fix the problem in a new patch release instead.

## 6. Verify the published release

Download the assets you want and `SHA256SUMS.txt` from the release page into one directory, then:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing      # Linux
shasum -a 256 -c SHA256SUMS.txt --ignore-missing  # macOS
```

On Windows (PowerShell):

```powershell
Get-Content SHA256SUMS.txt | ForEach-Object {
    $hash, $name = $_ -split '\s+', 2
    if (Test-Path -LiteralPath $name) {
        if ((Get-FileHash -LiteralPath $name -Algorithm SHA256).Hash -eq $hash) { "${name}: OK" } else { "${name}: FAILED" }
    }
}
```

Then check that `nybble --version` prints the new version on each platform, and that the Windows
`nybble.exe` file properties show it too.

## 7. After the release

Extract `nybble-vX.Y.Z-package-manifests.tar.gz` and submit the rendered manifests to the package
managers listed in the [README](README.md#installation) (Homebrew, WinGet, Scoop, AUR and Flathub).
