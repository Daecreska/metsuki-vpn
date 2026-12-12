param(
    [switch]$WithXray,
    [switch]$SkipRun
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Write-Step($message) {
    Write-Host "`n==> $message" -ForegroundColor Cyan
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