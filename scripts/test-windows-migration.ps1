param([Parameter(Mandatory)][string]$Assets)
$ErrorActionPreference = 'Stop'
$Assets = (Resolve-Path -LiteralPath $Assets).Path
$installerPath = Join-Path $Assets 'install-windows.ps1'
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
$originalProfile = $env:USERPROFILE
$originalAppData = $env:APPDATA
$originalLocal = $env:LOCALAPPDATA
$originalPath = $env:Path
$originalUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$env:USERPROFILE = $testRoot
$env:APPDATA = Join-Path $testRoot 'Roaming'
$env:LOCALAPPDATA = Join-Path $testRoot 'Local'
$legacy = Join-Path $testRoot '.ku-wl-autologin'
$envFile = Join-Path $legacy '.env'
$legacyScript = Join-Path $testRoot 'ku-wl-auto-login.ps1'
$untouchedFile = Join-Path $legacy 'keep.txt'
$primary = 'migration-primary-' + [Guid]::NewGuid().ToString('N')
$backup = 'migration-backup-' + [Guid]::NewGuid().ToString('N')
$migrationFixture = @{ Removed = $false; InvalidManifest = $false }

function Invoke-WebRequest {
    param([switch]$UseBasicParsing, [string]$Uri, [string]$OutFile, [int]$TimeoutSec)
    $name = [IO.Path]::GetFileName($Uri)
    if (-not $OutFile -and $name -eq 'install-windows.ps1') {
        return [pscustomobject]@{ Content = [IO.File]::ReadAllBytes($installerPath) }
    }
    if ($migrationFixture.InvalidManifest -and $name -eq 'SHA256SUMS-windows') {
        Set-Content -LiteralPath $OutFile -Value 'invalid checksum'
    } else {
        Copy-Item -LiteralPath (Join-Path $Assets $name) -Destination $OutFile -Force
    }
}
function Get-ScheduledTask {
    if (-not $migrationFixture.Removed) {
        [pscustomobject]@{
            TaskName = 'KU-WL-AutoLogin'
            TaskPath = '\'
            Principal = @{ UserId = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
            Settings = @{ Enabled = $false }
            State = 'Disabled'
        }
    }
}
function Unregister-ScheduledTask {
    param($InputObject, [switch]$Confirm)
    if ($InputObject.TaskName -ne 'KU-WL-AutoLogin') { throw 'Unexpected task removal.' }
    $migrationFixture.Removed = $true
}

try {
    New-Item -ItemType Directory -Path $legacy -Force | Out-Null
    Set-Content -LiteralPath $envFile -Encoding UTF8 -Value @(
        "SERAPH_ID=$primary"
        'PASSWORD=fixture=primary'
        "BACKUP_SERAPH_ID=$backup"
        'BACKUP_PASSWORD=fixture-backup'
    )
    Set-Content -LiteralPath $legacyScript -Value '# legacy'
    Set-Content -LiteralPath $untouchedFile -Value 'do not delete'

    $migrationFixture.InvalidManifest = $true
    try {
        & $installerPath -MigrateLegacy
        throw 'The migration accepted an invalid checksum.'
    } catch {
        if ($_.Exception.Message -notlike 'Checksum verification failed*') { throw }
    }
    if ($migrationFixture.Removed -or -not (Test-Path -LiteralPath $envFile) -or -not (Test-Path -LiteralPath $legacyScript)) {
        throw 'A failed download removed legacy data.'
    }

    $migrationFixture.InvalidManifest = $false
    $readme = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../README.md') -Raw
    $migration = [regex]::Match($readme, '(?s)### Migrating from the Windows PowerShell script.*?```powershell\s*([^`]+)```')
    if (-not $migration.Success) { throw 'Missing PowerShell migration block in README.' }
    & ([scriptblock]::Create($migration.Groups[1].Value))
    if (-not $migrationFixture.Removed -or (Test-Path -LiteralPath $envFile) -or (Test-Path -LiteralPath $legacyScript)) {
        throw 'Legacy cleanup did not finish.'
    }
    if (-not (Test-Path -LiteralPath $untouchedFile)) { throw 'Migration removed an unrelated file.' }
    $installed = Join-Path $env:LOCALAPPDATA 'KUWL\bin\kuwl.exe'
    $configPath = & $installed config --path
    if ($LASTEXITCODE -ne 0) { throw 'Installed CLI did not run.' }
    $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
    if ($config.primary -ne $primary -or $config.backup -ne $backup) { throw 'Legacy accounts did not transfer.' }
    & $installerPath -MigrateLegacy
} finally {
    & cmdkey.exe "/delete:kuwl-auto-login:$primary" | Out-Null
    & cmdkey.exe "/delete:kuwl-auto-login:$backup" | Out-Null
    [Environment]::SetEnvironmentVariable('Path', $originalUserPath, 'User')
    $env:USERPROFILE = $originalProfile
    $env:APPDATA = $originalAppData
    $env:LOCALAPPDATA = $originalLocal
    $env:Path = $originalPath
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
