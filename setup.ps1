param(
    [switch]$WithXray,
    [switch]$SkipRun,
    [switch]$SkipChecksum
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$WINTUN_0141_SHA256 = "07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51"

function Write-Step($message) {
    Write-Host "`n==> $message" -ForegroundColor Cyan
}

function Assert-FileSha256([string]$FilePath, [string]$ExpectedHash, [string]$Label) {
    $actual = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToUpperInvariant()
    if (-not $ExpectedHash) {
        if ($SkipChecksum) {
            Write-Host "SHA-256 ($Label, unverified): $actual" -ForegroundColor Yellow
            return
        }
        Remove-Item -LiteralPath $FilePath -Force -ErrorAction SilentlyContinue
        throw "No published SHA-256 checksum available for $Label (computed $actual). Pass -SkipChecksum to bypass."
    }
    $expected = $ExpectedHash.Trim().ToUpperInvariant()
    if ($actual -ne $expected) {
        Remove-Item -LiteralPath $FilePath -Force -ErrorAction SilentlyContinue
        throw "SHA-256 mismatch for $Label! Expected $expected, got $actual."
    }
    Write-Host "SHA-256 verified ($Label): $actual" -ForegroundColor Green
}

function Resolve-ReleaseAssetSha256($Release, $Asset, [hashtable]$Headers) {
    if ($Asset.digest -and ($Asset.digest -match '^sha256:([0-9a-fA-F]{64})$')) {
        return $Matches[1].ToUpperInvariant()
    }
    $escaped = [regex]::Escape($Asset.name)
    $sidecar = $Release.assets | Where-Object {
        $_.name -eq "$($Asset.name).sha256" -or
        $_.name -eq "$($Asset.name).dgst" -or
        $_.name -match '(?i)(sha256|checksums)'
    } | Select-Object -First 1
    if (-not $sidecar) {
        return $null
    }
    $rawContent = (Invoke-WebRequest -Uri $sidecar.browser_download_url -Headers $Headers).Content
    $text = if ($rawContent -is [byte[]]) {
        [System.Text.Encoding]::UTF8.GetString($rawContent)
    } else {
        [string]$rawContent
    }
    foreach ($line in ($text -split "`r?`n")) {
        if ($line -match "([0-9a-fA-F]{64}).*$escaped") {
            return $Matches[1].ToUpperInvariant()
        }
        if ($line -match "(?i)SHA2-?256\(\s*$escaped\s*\)\s*=\s*([0-9a-fA-F]{64})") {
            return $Matches[1].ToUpperInvariant()
        }
        if ($sidecar.name -eq "$($Asset.name).dgst" -and $line -match '(?i)^\s*SHA2?-?256\s*=\s*([0-9a-fA-F]{64})\b') {
            return $Matches[1].ToUpperInvariant()
        }
        if ($sidecar.name -eq "$($Asset.name).sha256" -and $line -match '^\s*([0-9a-fA-F]{64})\b') {
            return $Matches[1].ToUpperInvariant()
        }
    }
    return $null
}

$Project = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Project

Write-Step "Checking Node.js, npm and Rust toolchain"
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "Node.js not found. Installing Node.js LTS via winget..." -ForegroundColor Yellow
        winget install -e --id OpenJS.NodeJS.LTS --accept-source-agreements --accept-package-agreements
        $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
    }
}
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw "Node.js 22+ is required. Install from https://nodejs.org/ and run setup.ps1 again."
}
Write-Host ("Node: " + (node --version))
Write-Host ("npm:  " + (npm --version))

$CoreDir = Join-Path $Project "runtime\core"
$TempDir = Join-Path $env:TEMP ("sutemi-core-setup-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $CoreDir, $TempDir | Out-Null

function Get-GitHubReleaseAsset([string]$Repo, [string]$Tag, [string]$Pattern, [string]$Destination) {
    $api = if ($Tag) {
        "https://api.github.com/repos/$Repo/releases/tags/$Tag"
    } else {
        "https://api.github.com/repos/$Repo/releases/latest"
    }
    $headers = @{
        "Accept"     = "application/vnd.github+json"
        "User-Agent" = "Sutemi-Setup"
    }
    if ($env:GH_TOKEN) {
        $headers["Authorization"] = "Bearer $($env:GH_TOKEN)"
    }
    $release = Invoke-RestMethod -Uri $api -Headers $headers
    $asset = $release.assets | Where-Object { $_.name -match $Pattern } | Select-Object -First 1
    if (-not $asset) {
        $names = ($release.assets | ForEach-Object { $_.name }) -join "`n - "
        throw "No matching asset for '$Pattern' in $Repo ($($release.tag_name)). Available:`n - $names"
    }
    Write-Host ("Downloading " + $asset.name + " (" + [math]::Round($asset.size / 1MB, 1) + " MB)...")
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $Destination -Headers @{ "User-Agent" = "Sutemi-Setup" }
    $expectedSha = Resolve-ReleaseAssetSha256 $release $asset @{ "User-Agent" = "Sutemi-Setup" }
    if ($SkipChecksum) {
        $actualSha = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToUpperInvariant()
        Write-Host "SHA-256 ($($asset.name), -SkipChecksum): $actualSha" -ForegroundColor Yellow
    } else {
        Assert-FileSha256 $Destination $expectedSha $asset.name
    }
    return @{ Tag = $release.tag_name; Name = $asset.name }
}

function Copy-FileFromZip([string]$ZipPath, [string]$Filter, [string]$DestinationFile) {
    $extract = Join-Path $TempDir ([guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $extract | Out-Null
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $extract -Force
    $found = Get-ChildItem -Path $extract -Filter $Filter -File -Recurse | Select-Object -First 1
    if (-not $found) {
        throw "$Filter was not found inside $ZipPath"
    }
    Copy-Item -LiteralPath $found.FullName -Destination $DestinationFile -Force
    $lic = Get-ChildItem -Path $found.DirectoryName -Filter "LICENSE*" -File -ErrorAction SilentlyContinue | Select-Object -First 1
    return $lic
}

try {
    $singBoxExe = Join-Path $CoreDir "sing-box.exe"
    $singBoxTag = "installed"
    if (-not (Test-Path $singBoxExe)) {
        Write-Step "Downloading official sing-box v1.11.15 (Windows amd64)"
        $sbZip = Join-Path $TempDir "sing-box.zip"
        $meta = Get-GitHubReleaseAsset "SagerNet/sing-box" "v1.11.15" '(?i)sing-box-.*-windows-amd64\.zip$' $sbZip
        $singBoxTag = $meta.Tag
        $lic = Copy-FileFromZip $sbZip "sing-box.exe" $singBoxExe
        if ($lic) {
            Copy-Item -LiteralPath $lic.FullName -Destination (Join-Path $CoreDir "LICENSE-sing-box.txt") -Force
        }
    } else {
        Write-Step "sing-box.exe already present in runtime\core"
    }

    $wintunDll = Join-Path $CoreDir "wintun.dll"
    if (-not (Test-Path $wintunDll)) {
        Write-Step "Downloading official Wintun driver DLL (Windows amd64) for TUN mode"
        try {
            $wtZip = Join-Path $TempDir "wintun.zip"
            Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $wtZip -Headers @{ "User-Agent" = "Sutemi-Setup" }
            if ($SkipChecksum) {
                $wtSha = (Get-FileHash -LiteralPath $wtZip -Algorithm SHA256).Hash.ToUpperInvariant()
                Write-Host "SHA-256 (wintun-0.14.1.zip, -SkipChecksum): $wtSha" -ForegroundColor Yellow
            } else {
                Assert-FileSha256 $wtZip $WINTUN_0141_SHA256 "wintun-0.14.1.zip"
            }
            $wtExtract = Join-Path $TempDir "wintun"
            Expand-Archive -LiteralPath $wtZip -DestinationPath $wtExtract -Force
            $dll = Get-ChildItem -Path $wtExtract -Filter "wintun.dll" -File -Recurse | Where-Object { $_.DirectoryName -match 'amd64' } | Select-Object -First 1
            if ($dll) {
                Copy-Item -LiteralPath $dll.FullName -Destination $wintunDll -Force
                Write-Host "Installed wintun.dll (amd64)"
            }
        } catch {
            Write-Host "Warning: Wintun download skipped ($($_.Exception.Message)). System Proxy mode works without it." -ForegroundColor Yellow
        }
    } else {
        Write-Step "wintun.dll already present in runtime\core"
    }

    if ($WithXray) {
        $xrayExe = Join-Path $CoreDir "xray.exe"
        if (-not (Test-Path $xrayExe)) {
            Write-Step "Downloading official Xray-core (Windows 64)"
            $xrZip = Join-Path $TempDir "xray.zip"
            $null = Get-GitHubReleaseAsset "XTLS/Xray-core" "" '(?i)Xray-windows-64\.zip$' $xrZip
            $lic = Copy-FileFromZip $xrZip "xray.exe" $xrayExe
            if ($lic) {
                Copy-Item -LiteralPath $lic.FullName -Destination (Join-Path $CoreDir "LICENSE-xray.txt") -Force
            }
        }
    }

    $noticePath = Join-Path $CoreDir "NOTICE.txt"
    @(
        "Sutemi Bundled Open-Source Core Components"
        "=========================================="
        "1. sing-box ($singBoxTag) - https://github.com/SagerNet/sing-box (GPL-3.0-or-later)"
        "2. Wintun (0.14.1) - https://www.wintun.net/ (GPL-2.0 / Prebuilt Signed Binary)"
        "3. Xray-core (optional) - https://github.com/XTLS/Xray-core (MPL-2.0)"
    ) | Set-Content -LiteralPath $noticePath -Encoding UTF8

    Write-Step "Installing npm dependencies"
    npm install --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) {
        throw "npm install failed with exit code $LASTEXITCODE"
    }

    if (-not $SkipRun) {
        if (Get-Command cargo -ErrorAction SilentlyContinue) {
            Write-Step "Starting Sutemi (Tauri v2 Dev)"
            npm run tauri:dev
        } else {
            Write-Step "Rust/cargo not found; starting browser preview server"
            npm run dev
        }
    }
}
finally {
    Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
}