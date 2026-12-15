param(
    [switch]$NoSetup,
    [switch]$MigrateLegacy
)

$ErrorActionPreference = 'Stop'
if ($MigrateLegacy -and $NoSetup) { throw 'Legacy migration requires account setup.' }

function Get-Sha256($Path) {
    $hasher = [Security.Cryptography.SHA256]::Create()
    try {
        $file = [IO.File]::OpenRead($Path)
        try {
            return [BitConverter]::ToString($hasher.ComputeHash($file)).Replace('-', '')
        } finally {
            $file.Dispose()
        }
    } finally {
        $hasher.Dispose()
    }
}

function Get-PlainItem($Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Migration stopped at a linked path. Review this path manually: $Path"
    }
    return $item
}

function Remove-LegacyFile($Path) {
    $item = Get-PlainItem $Path
    if ($item -and -not $item.PSIsContainer) {
        Remove-Item -LiteralPath $Path -Force
    }
}

function Remove-EmptyLegacyFolder($Path) {
    $item = Get-PlainItem $Path
    if ($item -and $item.PSIsContainer -and -not (Get-ChildItem -LiteralPath $Path -Force | Select-Object -First 1)) {
        [IO.Directory]::Delete($Path)
    }
}

$architecture = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) { $architecture = $env:PROCESSOR_ARCHITEW6432 }
switch ($architecture) {
    'AMD64' { $asset = 'kuwl-windows-amd64.exe' }
    'ARM64' { $asset = 'kuwl-windows-arm64.exe' }
    default { throw "KU-WL supports x64 and ARM64 Windows. Detected $architecture." }
}

$legacyTasks = @()
$existingWatcher = $null
$legacyFolder = Join-Path $env:USERPROFILE '.ku-wl-autologin'
$legacyLogs = Join-Path $legacyFolder 'logs'
$legacyCopy = Join-Path $env:USERPROFILE 'ku-wl-auto-login.ps1'
$legacyFiles = @(
    (Join-Path $legacyFolder 'ku-wl-auto-login.ps1')
    (Join-Path $legacyFolder 'silent-launch.vbs')
    (Join-Path $legacyFolder 'silent-event.vbs')
    (Join-Path $legacyFolder 'session.json')
    (Join-Path $legacyFolder '.env')
    (Join-Path $legacyLogs 'autologin.log')
    $legacyCopy
)

if ($MigrateLegacy) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open Command Prompt as administrator under the same Windows account that installed the old KU-WL app, then rerun the migration command.'
    }

    foreach ($path in (@($legacyFolder, $legacyLogs) + $legacyFiles)) {
        Get-PlainItem $path | Out-Null
    }

    $sid = $identity.User.Value
    $rootTasks = @(Get-ScheduledTask | Where-Object { $_.TaskPath -eq '\' })
    $legacyTasks = @($rootTasks | Where-Object { $_.TaskName -in @('KU-WL-AutoLogin', 'KU-WL-AutoLogin-WiFiEvent') })
    $existingWatcher = $rootTasks | Where-Object { $_.TaskName -eq "KUWL-$sid" } | Select-Object -First 1
    foreach ($task in $legacyTasks) {
        $owner = $task.Principal.UserId
        # Older task XML did not always supply a principal ID. In that case
        # confirm that the action points into this Windows user's profile.
        if ($owner -and $owner -ne $sid -and $owner -ne $identity.Name -and $owner -ne $env:USERNAME) {
            try { $owner = ([Security.Principal.NTAccount]$owner).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
            if ($owner -ne $sid) { throw "Legacy task $($task.TaskName) belongs to another Windows user." }
        }
        if (-not $owner) {
            $action = (($task.Actions | ForEach-Object { $_.Execute; $_.Arguments }) -join ' ')
            $profilePath = $legacyFolder + '\'
            if ($action.IndexOf($profilePath, [StringComparison]::OrdinalIgnoreCase) -lt 0 -and
                $action.IndexOf($legacyCopy, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
                throw "Could not verify ownership of legacy task $($task.TaskName)."
            }
        }
    }
}

$release = 'https://github.com/thyjeff/ku-wl-auto-login/releases/latest/download'
$bin = Join-Path $env:LOCALAPPDATA 'KUWL\bin'
$destination = Join-Path $bin 'kuwl.exe'
New-Item -ItemType Directory -Path $bin -Force | Out-Null
$work = Join-Path $bin ([Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$resumeWatcher = $false
try {
    $download = Join-Path $work $asset
    $manifest = Join-Path $work 'SHA256SUMS-windows'
    $previousTLS = [Net.ServicePointManager]::SecurityProtocol
    try {
        [Net.ServicePointManager]::SecurityProtocol = $previousTLS -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri "$release/$asset" -OutFile $download -TimeoutSec 120
        Invoke-WebRequest -UseBasicParsing -Uri "$release/SHA256SUMS-windows" -OutFile $manifest -TimeoutSec 30
    } finally {
        [Net.ServicePointManager]::SecurityProtocol = $previousTLS
    }
    $pattern = '^([0-9a-fA-F]{64})  ' + [regex]::Escape($asset) + '$'
    $expected = @(Select-String -LiteralPath $manifest -Pattern $pattern)
    $downloadHash = (Get-Sha256 $download)
    if ($expected.Count -ne 1 -or $downloadHash -ne $expected[0].Matches[0].Groups[1].Value) {
        throw "Checksum verification failed for $asset."
    }
    if (Test-Path -LiteralPath $destination) {
        if ((Get-Sha256 $destination) -ne $downloadHash) {
            if ($existingWatcher -and $existingWatcher.State -eq 'Running') {
                Stop-ScheduledTask -InputObject $existingWatcher
                $resumeWatcher = $true
            }
            try {
                [IO.File]::Replace($download, $destination, (Join-Path $work 'previous.exe'))
            } catch {
                throw 'Could not replace kuwl.exe. Close any open kuwl watch terminal, or run kuwl disable if background login is running, then retry.'
            }
        }
    } else {
        [IO.File]::Move($download, $destination)
    }

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($userPath -split ';') -notcontains $bin) {
        $entries = @($bin, $userPath) | Where-Object { $_ }
        [Environment]::SetEnvironmentVariable('Path', ($entries -join ';'), 'User')
    }
    if (($env:Path -split ';') -notcontains $bin) { $env:Path = "$bin;$env:Path" }

    Write-Host "Installed $destination"
    $configPath = & $destination config --path
    if ($LASTEXITCODE -ne 0) { throw 'Could not locate the KU-WL settings file.' }
    if (-not $NoSetup -and -not (Test-Path -LiteralPath $configPath)) {
        & $destination setup
        if ($LASTEXITCODE -ne 0) { throw 'Installation succeeded but account setup failed. The legacy files were kept.' }
    }

    if ($MigrateLegacy) {
        & $destination verify-legacy-migration
        if ($LASTEXITCODE -ne 0) { throw 'Legacy migration could not be verified. The old tasks and files were kept.' }

        $enabledLegacy = @($legacyTasks | Where-Object { $_.Settings.Enabled })
        $paused = @()
        $handoffAttempted = $false
        try {
            foreach ($task in $enabledLegacy) {
                Disable-ScheduledTask -InputObject $task | Out-Null
                $paused += $task
                if ($task.State -in @('Running', 'Queued')) { Stop-ScheduledTask -InputObject $task }
            }
            if ($enabledLegacy.Count -gt 0) {
                # Verify again after stopping the old writer, which could have
                # changed the credential file during its last sign-in.
                & $destination verify-legacy-migration
                if ($LASTEXITCODE -ne 0) { throw 'The old accounts changed during migration. No old files were removed.' }
                $handoffAttempted = $true
                & $destination enable
                if ($LASTEXITCODE -ne 0) { throw 'Could not enable the new background task.' }
                $resumeWatcher = $false
            }
        } catch {
            if ($handoffAttempted -and -not $existingWatcher) {
                try { & $destination disable } catch { Write-Warning 'Could not remove the new background task.' }
            }
            foreach ($task in $paused) {
                Enable-ScheduledTask -InputObject $task -ErrorAction Continue | Out-Null
                if ($task.State -eq 'Running') { Start-ScheduledTask -InputObject $task -ErrorAction Continue }
            }
            throw
        }
        foreach ($task in $legacyTasks) {
            Unregister-ScheduledTask -InputObject $task -Confirm:$false
        }
        foreach ($path in $legacyFiles) { Remove-LegacyFile $path }
        Remove-EmptyLegacyFolder $legacyLogs
        Remove-EmptyLegacyFolder $legacyFolder
        Write-Host 'Windows migration complete. Future releases can be installed with kuwl update.'
    }
} finally {
    if ($resumeWatcher) { Start-ScheduledTask -InputObject $existingWatcher -ErrorAction Continue }
    Remove-Item -LiteralPath $work -Recurse -Force
}
