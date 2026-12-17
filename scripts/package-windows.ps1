# Builds the Windows release: a portable ZIP and, when the WiX v4 toolset is installed, an x64 MSI.
#
# Both ship two builds of the same program side by side:
# - nybble.exe, built for the GUI subsystem; the Start-menu shortcut launches it.
# - nybble.com, built with the "console" feature for the console subsystem. cmd and PowerShell
#   resolve "nybble" to nybble.com before nybble.exe (PATHEXT lists .COM first), so CLI commands
#   print to the terminal and return their exit codes.
#
# Usage: scripts/package-windows.ps1 [-Version <version>] [-OutDir <dir>]
#            [-Binary <GUI build> -ConsoleBinary <console build>]
# Without -Binary and -ConsoleBinary, the script builds both with cargo.
param(
    [string]$Version = "",
    [string]$Binary = "",
    [string]$ConsoleBinary = "",
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"
$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if ([string]::IsNullOrWhiteSpace($Binary) -ne [string]::IsNullOrWhiteSpace($ConsoleBinary)) {
    throw "Pass both -Binary (the GUI build) and -ConsoleBinary (the build with the console feature), or neither."
}

# Builds nybble-app in release mode with the given extra cargo arguments, and returns the path of
# the executable as cargo reports it (this follows CARGO_TARGET_DIR and build.target-dir). Cargo
# runs from the repository root because it reads .cargo/config.toml (which links the C runtime
# statically) from the current directory, not from the manifest's.
function Invoke-ReleaseBuild([string[]]$CargoArgs) {
    Push-Location $RootDir
    try {
        $messages = & cargo build --locked --release -p nybble-app --message-format=json-render-diagnostics @CargoArgs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }
    $executable = $null
    foreach ($line in $messages) {
        if (-not $line.StartsWith("{")) { continue }
        $message = $line | ConvertFrom-Json
        if ($message.reason -eq "compiler-artifact" -and $message.target.name -eq "nybble" -and $message.executable) {
            $executable = $message.executable
        }
    }
    if (-not $executable) { throw "cargo build reported no nybble executable" }
    return $executable
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    $match = Select-String -Path (Join-Path $RootDir "Cargo.toml") -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
    $Version = $match.Matches[0].Groups[1].Value
}
$Version = $Version.TrimStart("v")

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RootDir "dist"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path

# Third-party notices for the ZIP and the MSI. Generated before the build, so that a missing
# cargo-about stops the script early.
$Notices = Join-Path $OutDir "THIRD-PARTY-NOTICES.txt"
& (Join-Path $PSScriptRoot "third-party-notices.ps1") -Output $Notices
$Notices = (Resolve-Path $Notices).Path

# The ZIP and the MSI take both binaries from this directory.
$BinStage = Join-Path $OutDir "stage-win-bin"
if (Test-Path $BinStage) { Remove-Item -Recurse -Force $BinStage }
New-Item -ItemType Directory -Force -Path $BinStage | Out-Null
$GuiExe = Join-Path $BinStage "nybble.exe"
$ConsoleCom = Join-Path $BinStage "nybble.com"

if ([string]::IsNullOrWhiteSpace($Binary)) {
    # Both builds write the same target\release\nybble.exe, so each one is copied out before the
    # next build. The console build only recompiles nybble-app itself.
    Copy-Item -LiteralPath (Invoke-ReleaseBuild @()) -Destination $GuiExe
    Copy-Item -LiteralPath (Invoke-ReleaseBuild @("--features", "console")) -Destination $ConsoleCom
} else {
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Binary).Path -Destination $GuiExe
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $ConsoleBinary).Path -Destination $ConsoleCom
}

# Optional Authenticode signing when WINDOWS_CERT_PFX is provided
if (-not [string]::IsNullOrWhiteSpace($env:WINDOWS_CERT_PFX) -and (Test-Path $env:WINDOWS_CERT_PFX)) {
    $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($signtool) {
        & $signtool.Source sign /f $env:WINDOWS_CERT_PFX /p $env:WINDOWS_CERT_PASSWORD /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $GuiExe $ConsoleCom
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
}

# Portable ZIP
$ZipStage = Join-Path $OutDir "stage-win-zip"
if (Test-Path $ZipStage) { Remove-Item -Recurse -Force $ZipStage }
New-Item -ItemType Directory -Force -Path (Join-Path $ZipStage "schemas") | Out-Null
Copy-Item -LiteralPath $GuiExe, $ConsoleCom -Destination $ZipStage
Copy-Item (Join-Path $RootDir "schemas\*.toml") (Join-Path $ZipStage "schemas")
Copy-Item (Join-Path $RootDir "LICENSE-MIT"), (Join-Path $RootDir "LICENSE-APACHE"), $Notices, (Join-Path $RootDir "README.md") $ZipStage

$ZipName = "nybble-v$Version-x86_64-windows.zip"
$ZipPath = Join-Path $OutDir $ZipName
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path (Join-Path $ZipStage "*") -DestinationPath $ZipPath
$ZipHash = (Get-FileHash -Algorithm SHA256 $ZipPath).Hash.ToLower()
[System.IO.File]::WriteAllText((Join-Path $OutDir "$ZipName.sha256"), "$ZipHash  $ZipName`n", [System.Text.Encoding]::ASCII)
Remove-Item -Recurse -Force $ZipStage

# Optional WiX v4 MSI installer
$wix = Get-Command wix.exe -ErrorAction SilentlyContinue
if (-not $wix) { $wix = Get-Command wix -ErrorAction SilentlyContinue }
if ($wix) {
    $MsiVersion = ($Version -split '-')[0]
    $MsiName = "nybble-v$Version-x86_64.msi"
    $MsiPath = Join-Path $OutDir $MsiName
    # -arch x64: WiX builds x86 packages by default, whose components Windows Installer treats
    # as 32-bit even under ProgramFiles64Folder.
    & $wix.Source build (Join-Path $RootDir "packaging\windows\nybble.wxs") `
        -arch x64 `
        -d "ProductVersion=$MsiVersion" `
        -d "RepoRoot=$RootDir" `
        -d "BinaryPath=$GuiExe" `
        -d "ConsoleBinaryPath=$ConsoleCom" `
        -d "NoticesPath=$Notices" `
        -o $MsiPath
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if (-not [string]::IsNullOrWhiteSpace($env:WINDOWS_CERT_PFX) -and (Test-Path $env:WINDOWS_CERT_PFX)) {
        $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
        if ($signtool) {
            & $signtool.Source sign /f $env:WINDOWS_CERT_PFX /p $env:WINDOWS_CERT_PASSWORD /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $MsiPath
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
    }
    $MsiHash = (Get-FileHash -Algorithm SHA256 $MsiPath).Hash.ToLower()
    [System.IO.File]::WriteAllText((Join-Path $OutDir "$MsiName.sha256"), "$MsiHash  $MsiName`n", [System.Text.Encoding]::ASCII)
} else {
    Write-Host "WiX toolset (wix) not installed; built portable ZIP only."
}
Remove-Item -Recurse -Force $BinStage
