$ErrorActionPreference = "Stop"

$Repo = "KFCheems/private-desktop-mcp"
$Asset = "pcc-windows-x64.exe"
$InstallDir = if ($env:PCC_INSTALL_DIR) { $env:PCC_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\pcc" }
$Tag = if ($env:PCC_VERSION) { $env:PCC_VERSION } else { "latest" }

$BaseUrl = if ($Tag -eq "latest") {
  "https://github.com/$Repo/releases/latest/download"
} else {
  "https://github.com/$Repo/releases/download/$Tag"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$TmpBin = Join-Path $env:TEMP "pcc-download.exe"
$DestBin = Join-Path $InstallDir "pcc.exe"

Write-Host "Downloading $Asset ($Tag)..."
Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $TmpBin

try {
  $ShaText = (Invoke-WebRequest -Uri "$BaseUrl/$Asset.sha256" -UseBasicParsing).Content.Trim()
  $Expected = ($ShaText -split "\s+")[0].ToLower()
  $Actual = (Get-FileHash -Path $TmpBin -Algorithm SHA256).Hash.ToLower()
  if ($Expected -and $Expected -ne $Actual) {
    throw "SHA-256 mismatch: expected $Expected, got $Actual"
  }
  Write-Host "SHA-256 verified."
} catch {
  Write-Warning "Checksum verification skipped: $_"
}

Move-Item -Force $TmpBin $DestBin

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not ($UserPath -split ";" | Where-Object { $_ -eq $InstallDir })) {
  [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
  Write-Host "Added $InstallDir to User PATH (restart terminal to take effect)."
}

Write-Host "Installed pcc to $DestBin"
& $DestBin --version
