# Generates THIRD-PARTY-NOTICES.txt, the third-party notices file that ships in every release
# artifact. package-windows.ps1 calls it; it does the same as scripts/third-party-notices.sh,
# which documents the steps. Keep the two scripts in step.
#
# Usage: scripts/third-party-notices.ps1 -Output <file>
param(
    [Parameter(Mandatory = $true)]
    [string]$Output
)

$ErrorActionPreference = "Stop"
$CargoAboutVersion = "0.9.3"
$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$LicensesDir = Join-Path (Join-Path $RootDir "packaging") "licenses"
$Utf8 = New-Object System.Text.UTF8Encoding($false)

# Placeholders from generic license templates. cargo-about falls back to such a template when it
# cannot find a crate's own license file; resolve that with a clarification in about.toml.
$Placeholders = @(
    '<year>', '<YEAR>', '<copyright holders>', '<COPYRIGHT HOLDER>', '<owner>', '<OWNER>',
    '<organization>', '<ORGANIZATION>', '[yyyy]', '[year]', '[fullname]', '[name of copyright owner]'
)
# The appendix of the Apache License 2.0 holds this placeholder line as part of the license text.
$ApacheAppendixLine = 'Copyright [yyyy] [name of copyright owner]'

function Fail([string]$Message) {
    throw "THIRD-PARTY-NOTICES.txt: $Message"
}

function Invoke-Cargo([string[]]$Arguments) {
    & cargo @Arguments
    if ($LASTEXITCODE -ne 0) {
        Fail "cargo $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

$OutputDir = Split-Path -Parent $Output
if ([string]::IsNullOrWhiteSpace($OutputDir)) { $OutputDir = "." }
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$Output = Join-Path (Resolve-Path $OutputDir).Path (Split-Path -Leaf $Output)

$installed = ""
$previousPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = "Continue"
    $installed = ((& cargo about --version 2>$null) | Out-String).Trim()
} catch {
    $installed = ""
} finally {
    $ErrorActionPreference = $previousPreference
}
if ($installed -cne "cargo-about $CargoAboutVersion") {
    if ([string]::IsNullOrWhiteSpace($installed)) { $installed = "none" }
    Fail "cargo-about $CargoAboutVersion is required (found: $installed). Install it with: cargo install --locked --version $CargoAboutVersion --features cli cargo-about"
}

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("nybble-notices-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
try {
    $Rendered = Join-Path $WorkDir "rendered.txt"
    Push-Location $RootDir
    try {
        Invoke-Cargo @("fetch", "--locked")
        Invoke-Cargo @("about", "generate", "--frozen", "--fail", "-c", "about.toml", "-m", "crates/nybble-app/Cargo.toml",
            "-o", $Rendered, "packaging/licenses/THIRD-PARTY-NOTICES.hbs")
    } finally {
        Pop-Location
    }

    $lines = [System.IO.File]::ReadAllText($Rendered, $Utf8).Replace("`r", "").Split("`n")
    # A trailing newline leaves an empty last element; every line is written back with "`n".
    if ($lines.Length -gt 0 -and $lines[$lines.Length - 1] -eq "") {
        $lines = $lines[0..($lines.Length - 2)]
    }

    if (-not ($lines | Where-Object { $_ -ceq 'Used by:' })) {
        Fail "cargo-about rendered no crate licenses"
    }
    $unresolved = @()
    $placeholderLines = @()
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i]
        if ($line.Contains('UNRESOLVED-LICENSE')) {
            $unresolved += "$($i + 1):$line"
        }
        $trimmed = $line.Trim()
        if ($trimmed -cne $ApacheAppendixLine) {
            foreach ($placeholder in $Placeholders) {
                if ($trimmed.Contains($placeholder)) {
                    $placeholderLines += "$($i + 1):$trimmed"
                    break
                }
            }
        }
    }
    if ($unresolved.Count -gt 0) {
        $unresolved | ForEach-Object { [Console]::Error.WriteLine($_) }
        Fail "the crates above have no license file; see packaging/licenses/THIRD-PARTY-NOTICES.hbs"
    }
    if ($placeholderLines.Count -gt 0) {
        $placeholderLines | ForEach-Object { [Console]::Error.WriteLine($_) }
        Fail "the lines above hold license template placeholders; add clarifications to about.toml"
    }

    $builder = New-Object System.Text.StringBuilder
    foreach ($line in $lines) {
        if ($line -cmatch '^@@include ([A-Za-z0-9._-]+)@@$') {
            $include = Join-Path $LicensesDir $Matches[1]
            if (-not (Test-Path -LiteralPath $include -PathType Leaf)) {
                Fail "missing included file $include"
            }
            $text = [System.IO.File]::ReadAllText($include, $Utf8).Replace("`r", "")
            [void]$builder.Append($text)
            if (-not $text.EndsWith("`n")) { [void]$builder.Append("`n") }
        } elseif ($line.StartsWith('@@include')) {
            Fail "malformed include line: $line"
        } else {
            [void]$builder.Append($line).Append("`n")
        }
    }
    [System.IO.File]::WriteAllText($Output, $builder.ToString(), $Utf8)
} finally {
    Remove-Item -Recurse -Force -LiteralPath $WorkDir -ErrorAction SilentlyContinue
}
Write-Host "Generated $Output"
