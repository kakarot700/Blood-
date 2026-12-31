# Blood installer for Windows (x86_64) with mandatory SHA256 verification.
# Usage:
#   irm https://raw.githubusercontent.com/kakarot700/Blood-/main/install.ps1 | iex
$ErrorActionPreference = 'Stop'

$Repo = if ($env:BLOOD_REPO) { $env:BLOOD_REPO } else { 'kakarot700/Blood-' }
$Version = if ($env:BLOOD_VERSION) { $env:BLOOD_VERSION } else { 'latest' }
$InstallDir = if ($env:BLOOD_INSTALL_DIR) { $env:BLOOD_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'blood\bin' }
$Target = 'x86_64-pc-windows-msvc'

$BaseUrl = if ($Version -eq 'latest') {
    "https://github.com/$Repo/releases/latest/download"
} else {
    "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("blood-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    $SumsPath = Join-Path $TmpDir 'SHA256SUMS.txt'
    Write-Host "Fetching SHA256SUMS.txt from $BaseUrl..."
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    $MatchLine = Get-Content $SumsPath | Where-Object { $_ -match "blood-.*$([regex]::Escape($Target))\.zip$" } | Select-Object -First 1
    if (-not $MatchLine) {
        throw "No release asset found for $Target in SHA256SUMS.txt"
    }

    $Parts = ($MatchLine.Trim() -split '\s+')
    $ExpectedSha = $Parts[0].ToLowerInvariant()
    $AssetName = $Parts[1].TrimStart('*')

    $ArchivePath = Join-Path $TmpDir $AssetName
    Write-Host "Downloading $AssetName..."
    Invoke-WebRequest -Uri "$BaseUrl/$AssetName" -OutFile $ArchivePath

    $ActualSha = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA256 verification failed for $AssetName (expected $ExpectedSha, got $ActualSha)"
    }
    Write-Host "SHA256 verified ($ActualSha)."

    $ExtractDir = Join-Path $TmpDir 'extracted'
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    $BinFile = Get-ChildItem -Path $ExtractDir -Filter 'blood.exe' -Recurse | Select-Object -First 1
    if (-not $BinFile) {
        throw "blood.exe not found inside $AssetName"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestPath = Join-Path $InstallDir 'blood.exe'
    $TmpDest = Join-Path $InstallDir 'blood.exe.tmp'
    Copy-Item -Path $BinFile.FullName -Destination $TmpDest -Force
    if (Test-Path $DestPath) {
        $OldPath = Join-Path $InstallDir 'blood.exe.old'
        if (Test-Path $OldPath) { Remove-Item $OldPath -Force }
        Move-Item -Path $DestPath -Destination $OldPath -Force
    }
    Move-Item -Path $TmpDest -Destination $DestPath -Force

    Write-Host ""
    Write-Host "Installed blood to $DestPath"
    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not ($UserPath -split ';' | Where-Object { $_ -eq $InstallDir })) {
        Write-Host "Add $InstallDir to your PATH:"
        Write-Host "  [Environment]::SetEnvironmentVariable('Path', `$env:Path + ';$InstallDir', 'User')"
    }
    Write-Host ""
    Write-Host "Next step: run 'blood setup' to wire your shell, AI agent hooks, MCP server, and git pre-commit hook."
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
