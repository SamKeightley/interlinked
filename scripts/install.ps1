# Zero-dependency SHA-256-verified installer for interlinked (Windows PowerShell 5.1+ / pwsh).
# Usage:
#   Invoke-WebRequest -Uri https://raw.githubusercontent.com/SamKeightley/interlinked/main/scripts/install.ps1 -OutFile install.ps1
#   .\install.ps1 [-FromSource] [-Version <tag>]

[CmdletBinding()]
param(
    [switch]$FromSource,
    [string]$Version = $env:INTERLINKED_VERSION,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = 'Stop'

foreach ($arg in ($ExtraArgs | Where-Object { $_ })) {
    if ($arg -eq '--from-source') {
        $FromSource = $true
    } elseif ($arg -eq '--help' -or $arg -eq '-h') {
        Write-Host 'Usage: .\install.ps1 [-FromSource] [-Version <tag>]'
        exit 0
    } else {
        throw "Unknown argument '$arg'. Expected -FromSource or -Version <tag>."
    }
}

$Repo = if ($env:INTERLINKED_REPO) { $env:INTERLINKED_REPO } else { 'SamKeightley/interlinked' }
$InstallRoot = if ($env:INTERLINKED_HOME) { $env:INTERLINKED_HOME } else { Join-Path $HOME '.interlinked' }
$BinDir = Join-Path $InstallRoot 'bin'
$DestBin = Join-Path $BinDir 'interlinked.exe'

$Tag = ''
if (-not [string]::IsNullOrWhiteSpace($Version)) {
    $trimmed = $Version.Trim()
    $Tag = if ($trimmed.StartsWith('v')) { $trimmed } else { "v$trimmed" }
}

function Show-PathHint {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $pathEntries = ((@($env:PATH, $userPath) -join ';') -split ';') |
        Where-Object { $_ } |
        ForEach-Object { $_.TrimEnd('\') }
    $normalizedBin = $BinDir.TrimEnd('\')
    if ($pathEntries -notcontains $normalizedBin) {
        Write-Host ''
        Write-Host "Add $BinDir to your persistent user PATH (and current session):"
        Write-Host "  [Environment]::SetEnvironmentVariable('Path', `"$BinDir;`" + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')"
        Write-Host "  `$env:PATH = `"$BinDir;`$env:PATH`""
    }
}

function Install-FromSource {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "'cargo' is required to build interlinked from source (https://rustup.rs)."
    }
    $gitUrl = "https://github.com/$Repo.git"
    Write-Host "Building interlinked from source ($gitUrl) into $BinDir..."
    New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
    $cargoArgs = @('install', '--locked', '--git', $gitUrl, '--root', $InstallRoot, '--force', 'interlinked-cli')
    if ($Tag) {
        $cargoArgs = @('install', '--locked', '--git', $gitUrl, '--tag', $Tag, '--root', $InstallRoot, '--force', 'interlinked-cli')
    }
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) {
        throw "cargo install failed with exit code $LASTEXITCODE"
    }
    Write-Host "Installed $DestBin"
    Show-PathHint
}

if ($FromSource) {
    Install-FromSource
    exit 0
}

$IsAmd64 = ($env:PROCESSOR_ARCHITECTURE -eq 'AMD64') -or ($env:PROCESSOR_ARCHITEW6432 -eq 'AMD64')
if (-not $IsAmd64) {
    $Arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    Write-Host "No prebuilt Windows binary for architecture '$Arch'; falling back to Cargo build."
    Install-FromSource
    exit 0
}

$Asset = 'interlinked-windows-x86_64.exe'
$BaseUrl = if ($Tag) {
    "https://github.com/$Repo/releases/download/$Tag"
} else {
    "https://github.com/$Repo/releases/latest/download"
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("interlinked-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $TmpSums = Join-Path $TmpDir 'SHA256SUMS.txt'
    $TmpBin = Join-Path $TmpDir $Asset
    $Downloaded = $false

    try {
        Write-Host "Downloading $Asset and SHA256SUMS.txt from $BaseUrl..."
        Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $TmpSums -UseBasicParsing
        Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $TmpBin -UseBasicParsing
        $Downloaded = $true
    } catch {
        Write-Host "Prebuilt release download unavailable at $BaseUrl ($($_.Exception.Message)); falling back to Cargo source install."
    }

    if (-not $Downloaded) {
        Install-FromSource
        exit 0
    }

    $ExpectedHash = $null
    foreach ($line in (Get-Content -Path $TmpSums -Encoding UTF8)) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(\S+)\s*$') {
            if ($Matches[2] -eq $Asset) {
                $ExpectedHash = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }

    if (-not $ExpectedHash) {
        throw "'$Asset' entry not found in SHA256SUMS.txt; refusing to install unverified binary."
    }

    $ActualHash = (Get-FileHash -Path $TmpBin -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 digest mismatch for $Asset (expected $ExpectedHash, got $ActualHash)."
    }

    New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
    $OldBin = "$DestBin.old"
    if (Test-Path -LiteralPath $DestBin) {
        Remove-Item -LiteralPath $OldBin -Force -ErrorAction SilentlyContinue
        Move-Item -LiteralPath $DestBin -Destination $OldBin -Force
    }
    Move-Item -LiteralPath $TmpBin -Destination $DestBin -Force
    Remove-Item -LiteralPath $OldBin -Force -ErrorAction SilentlyContinue
    Write-Host "Verified SHA-256 ($ActualHash) and installed $DestBin"
    Show-PathHint
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
