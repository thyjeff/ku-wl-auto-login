param([switch]$NoSetup)

$ErrorActionPreference = 'Stop'

$architecture = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) { $architecture = $env:PROCESSOR_ARCHITEW6432 }
switch ($architecture) {
    'AMD64' { $asset = 'kuwl-windows-amd64.exe' }
    'ARM64' { $asset = 'kuwl-windows-arm64.exe' }
    default { throw "KU-WL supports x64 and ARM64 Windows. Detected $architecture." }
}

$release = 'https://github.com/thyjeff/ku-wl-auto-login/releases/latest/download'
$bin = Join-Path $env:LOCALAPPDATA 'KUWL\bin'
$destination = Join-Path $bin 'kuwl.exe'
New-Item -ItemType Directory -Path $bin -Force | Out-Null
$work = Join-Path $bin ([Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null

try {
    $download = Join-Path $work $asset
    $manifest = Join-Path $work 'SHA256SUMS-windows'
    $previousTLS = [Net.ServicePointManager]::SecurityProtocol
    try {
        # Windows PowerShell can default to TLS versions GitHub has retired.
        [Net.ServicePointManager]::SecurityProtocol = $previousTLS -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri "$release/$asset" -OutFile $download -TimeoutSec 120
        Invoke-WebRequest -UseBasicParsing -Uri "$release/SHA256SUMS-windows" -OutFile $manifest -TimeoutSec 30
    } finally {
        [Net.ServicePointManager]::SecurityProtocol = $previousTLS
    }
    $pattern = '^([0-9a-fA-F]{64})  ' + [regex]::Escape($asset) + '$'
    $expected = @(Select-String -LiteralPath $manifest -Pattern $pattern)
    if ($expected.Count -ne 1 -or (Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash -ne $expected[0].Matches[0].Groups[1].Value) {
        throw "Checksum verification failed for $asset."
    }
    if (Test-Path -LiteralPath $destination) {
        try {
            [IO.File]::Replace($download, $destination, (Join-Path $work 'previous.exe'))
        } catch {
            throw 'Could not replace kuwl.exe. If the watcher is running, run kuwl disable or stop kuwl watch, then retry.'
        }
    } else {
        [IO.File]::Move($download, $destination)
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($userPath -split ';') -notcontains $bin) {
    $entries = @($userPath, $bin) | Where-Object { $_ }
    [Environment]::SetEnvironmentVariable('Path', ($entries -join ';'), 'User')
}
if (($env:Path -split ';') -notcontains $bin) { $env:Path += ";$bin" }

Write-Host "Installed $destination"
$configPath = & $destination config --path
if ($LASTEXITCODE -ne 0) { throw 'Could not locate the KU-WL settings file.' }
if (-not $NoSetup -and -not (Test-Path -LiteralPath $configPath)) {
    & $destination setup
    if ($LASTEXITCODE -ne 0) { throw 'Installation succeeded. Run kuwl setup to finish account setup.' }
}
