param(
    [string]$Version = "",
    [string]$Binary = "",
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"
$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if ([string]::IsNullOrWhiteSpace($Version)) {
    $match = Select-String -Path (Join-Path $RootDir "Cargo.toml") -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
    $Version = $match.Matches[0].Groups[1].Value
}
$Version = $Version.TrimStart("v")

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RootDir "dist"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

if ([string]::IsNullOrWhiteSpace($Binary)) {
    & cargo build --release -p nybble-app
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $Binary = Join-Path $RootDir "target\release\nybble.exe"
}
$Binary = (Resolve-Path $Binary).Path

# Optional Authenticode signing when WINDOWS_CERT_PFX is provided
if (-not [string]::IsNullOrWhiteSpace($env:WINDOWS_CERT_PFX) -and (Test-Path $env:WINDOWS_CERT_PFX)) {
    $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($signtool) {
        & $signtool.Source sign /f $env:WINDOWS_CERT_PFX /p $env:WINDOWS_CERT_PASSWORD /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $Binary
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
}

# Portable ZIP
$ZipStage = Join-Path $OutDir "stage-win-zip"
if (Test-Path $ZipStage) { Remove-Item -Recurse -Force $ZipStage }
New-Item -ItemType Directory -Force -Path (Join-Path $ZipStage "schemas") | Out-Null
Copy-Item $Binary (Join-Path $ZipStage "nybble.exe")
Copy-Item (Join-Path $RootDir "schemas\*.toml") (Join-Path $ZipStage "schemas")
Copy-Item (Join-Path $RootDir "LICENSE-MIT"), (Join-Path $RootDir "LICENSE-APACHE"), (Join-Path $RootDir "README.md") $ZipStage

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
    & $wix.Source build (Join-Path $RootDir "packaging\windows\nybble.wxs") `
        -d "ProductVersion=$MsiVersion" `
        -d "RepoRoot=$RootDir" `
        -d "BinaryPath=$Binary" `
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
