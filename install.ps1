# Blood installer for Windows (x86_64) with mandatory SHA256 verification.
# Usage:
#   irm https://raw.githubusercontent.com/kakarot700/Blood-/main/install.ps1 | iex
$ErrorActionPreference = 'Stop'

# Ensure TLS 1.2 is enabled on Windows PowerShell 5.1.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Arch = if ($env:PROCESSOR_ARCHITECTURE) { $env:PROCESSOR_ARCHITECTURE.ToUpperInvariant() } else { '' }
if ($Arch -ne 'AMD64' -and $Arch -ne 'X64') {
    throw "Unsupported Windows architecture '$Arch' (prebuilt binaries currently support x86_64/AMD64 only)"
}

$Repo = if ($env:BLOOD_REPO) { $env:BLOOD_REPO } else { 'kakarot700/Blood-' }
$Version = if ($env:BLOOD_VERSION) { $env:BLOOD_VERSION } else { 'latest' }
$InstallDir = if ($env:BLOOD_INSTALL_DIR) { $env:BLOOD_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'blood\bin' }
$Target = 'x86_64-pc-windows-msvc'

if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
    throw "Invalid BLOOD_REPO '$Repo' (expected owner/repo)"
}
if ($Version -ne 'latest' -and $Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$') {
    throw "Invalid BLOOD_VERSION '$Version' (expected 'latest' or semver tag like v0.2.0)"
}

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
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    $TargetRegex = [regex]::Escape($Target)
    $LinePattern = "^(?<sha>[0-9a-fA-F]{64})\s+\*?(?<asset>blood-v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?-$TargetRegex\.zip)$"
    $MatchObj = $null
    foreach ($Line in (Get-Content $SumsPath)) {
        $Trimmed = $Line.Trim()
        if ($Trimmed -match $LinePattern) {
            $MatchObj = $Matches
            break
        }
    }
    if (-not $MatchObj) {
        throw "No valid release asset entry found for $Target in SHA256SUMS.txt"
    }

    $ExpectedSha = $MatchObj['sha'].ToLowerInvariant()
    $AssetName = $MatchObj['asset']
    if ($AssetName -match '[/\\?#\s]' -or $AssetName.Contains('..')) {
        throw "Unsafe asset filename '$AssetName' in SHA256SUMS.txt"
    }

    $ArchivePath = Join-Path $TmpDir $AssetName
    Write-Host "Downloading $AssetName..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$AssetName" -OutFile $ArchivePath

    $ActualSha = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA256 verification failed for $AssetName (expected $ExpectedSha, got $ActualSha)"
    }
    Write-Host "SHA256 verified ($ActualSha)."

    # Safe anti-Zip-Slip extraction using System.IO.Compression.ZipFile.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $ExtractDir = Join-Path $TmpDir 'extracted'
    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    $ExtractRootFull = [System.IO.Path]::GetFullPath($ExtractDir)
    if (-not $ExtractRootFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
        $ExtractRootFull += [System.IO.Path]::DirectorySeparatorChar
    }

    $BinPath = $null
    $Zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        foreach ($Entry in $Zip.Entries) {
            # Skip directory entries.
            if ($Entry.FullName.EndsWith('/') -or $Entry.FullName.EndsWith('\') -or [string]::IsNullOrEmpty($Entry.Name)) {
                continue
            }
            $Rel = $Entry.FullName -replace '/', [System.IO.Path]::DirectorySeparatorChar
            if ([System.IO.Path]::IsPathRooted($Rel) -or $Rel.Contains('..')) {
                throw "Refusing unsafe ZIP entry path '$($Entry.FullName)'"
            }
            $DestFile = [System.IO.Path]::GetFullPath((Join-Path $ExtractDir $Rel))
            if (-not $DestFile.StartsWith($ExtractRootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Refusing Zip-Slip entry '$($Entry.FullName)'"
            }
            $ParentDir = [System.IO.Path]::GetDirectoryName($DestFile)
            if ($ParentDir -and -not (Test-Path $ParentDir)) {
                New-Item -ItemType Directory -Path $ParentDir -Force | Out-Null
            }
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($Entry, $DestFile, $true)
            if ($Entry.Name -eq 'blood.exe' -and -not $BinPath) {
                $BinPath = $DestFile
            }
        }
    } finally {
        $Zip.Dispose()
    }

    if (-not $BinPath -or -not (Test-Path $BinPath)) {
        throw "blood.exe not found inside $AssetName"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestPath = Join-Path $InstallDir 'blood.exe'
    $TmpDest = Join-Path $InstallDir ("blood.exe.tmp." + $PID)
    Copy-Item -Path $BinPath -Destination $TmpDest -Force
    if (Test-Path $DestPath) {
        $OldPath = Join-Path $InstallDir ("blood.exe.old." + $PID)
        if (Test-Path $OldPath) { Remove-Item $OldPath -Force }
        Move-Item -Path $DestPath -Destination $OldPath -Force
    }
    Move-Item -Path $TmpDest -Destination $DestPath -Force

    Write-Host ""
    Write-Host "Installed blood to $DestPath"
    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $UserEntries = @()
    if (-not [string]::IsNullOrWhiteSpace($UserPath)) {
        $UserEntries = $UserPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }
    $AlreadyInPath = $false
    foreach ($Entry in $UserEntries) {
        if ($Entry.TrimEnd('\').Equals($InstallDir.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) {
            $AlreadyInPath = $true
            break
        }
    }
    if (-not $AlreadyInPath) {
        $EscapedDir = $InstallDir.Replace("'", "''")
        Write-Host "Add $InstallDir to your User PATH:"
        Write-Host "  `$u = [Environment]::GetEnvironmentVariable('Path', 'User'); `$n = if ([string]::IsNullOrWhiteSpace(`$u)) { '$EscapedDir' } else { (`$u.TrimEnd(';') + ';$EscapedDir') }; [Environment]::SetEnvironmentVariable('Path', `$n, 'User')"
    }
    Write-Host ""
    Write-Host "Next step: run 'blood setup' to wire your shell, AI agent hooks, MCP server, and git pre-commit hook."
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
