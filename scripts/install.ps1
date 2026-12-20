# Standalone PowerShell installer for infra-red (ir & irx) on Windows.
# Environment overrides:
#   $env:IR_VERSION      Release tag to install (default: latest)
#   $env:IR_INSTALL_DIR  Destination directory (default: $env:LOCALAPPDATA\infra-red\bin)
#   $env:IR_REPO         GitHub owner/repo (default: l3enjamin/infra-red)

$ErrorActionPreference = "Stop"

$Repo = if ($env:IR_REPO) { $env:IR_REPO } else { "l3enjamin/infra-red" }
$Version = if ($env:IR_VERSION) { $env:IR_VERSION } else { "latest" }
$InstallDir = if ($env:IR_INSTALL_DIR) { $env:IR_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "infra-red\bin" }

$Target = "x86_64-pc-windows-msvc"
$Archive = "infra-red-$Target.zip"
$ChecksumFile = "$Archive.sha256"

if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $Tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("infra-red-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $ChecksumPath = Join-Path $TmpDir $ChecksumFile

    Write-Host "Downloading $Archive ($Version) from $Repo..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/$ChecksumFile" -OutFile $ChecksumPath -UseBasicParsing

    Write-Host "Verifying SHA-256 checksum..."
    $ExpectedHash = ((Get-Content $ChecksumPath -Raw).Trim() -split '\s+')[0].ToLower()
    $ActualHash = (Get-FileHash $ArchivePath -Algorithm SHA256).Hash.ToLower()

    if ($ExpectedHash -ne $ActualHash) {
        throw "SHA-256 checksum mismatch for $Archive`n  expected: $ExpectedHash`n  actual:   $ActualHash"
    }

    Write-Host "Extracting to $InstallDir..."
    $ExtractDir = Join-Path $TmpDir "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item (Join-Path $ExtractDir "ir.exe") (Join-Path $InstallDir "ir.exe") -Force
    Copy-Item (Join-Path $ExtractDir "irx.exe") (Join-Path $InstallDir "irx.exe") -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathEntries = if ($UserPath) { $UserPath -split ';' } else { @() }
    if ($PathEntries -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your User PATH (restart your terminal if needed)."
    }

    Write-Host "Installed:"
    Write-Host "  $(Join-Path $InstallDir 'ir.exe') ($(& (Join-Path $InstallDir 'ir.exe') --version))"
    Write-Host "  $(Join-Path $InstallDir 'irx.exe') ($(& (Join-Path $InstallDir 'irx.exe') --version))"
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
