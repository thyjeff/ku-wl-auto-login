# KU-WL Auto Login

Automatically sign in to Karunya’s **KU-WL** Wi-Fi captive portal with your Seraph account. Standalone builds are available for x64 and ARM64 on Linux, macOS, and Windows.

**Upgrading from the old Windows script?** If Command Prompt does not recognize `kuwl`, start with the [one-time Windows migration command](#migrating-from-the-windows-powershell-script). Use `kuwl update` for later standalone releases. See [v1.2.0](https://github.com/thyjeff/ku-wl-auto-login/releases/tag/v1.2.0) for downloads and release notes.

## Install

Run the command for your operating system while you have internet access. The installer verifies the release checksum and opens account setup on a fresh install.

### Linux

```sh
installer=$(curl --disable -fsSL --proto '=https' --proto-redir '=https' https://github.com/thyjeff/ku-wl-auto-login/releases/latest/download/install-linux.sh) && sh -c "$installer" && export PATH="$HOME/.local/bin:$PATH"
```

### macOS

```sh
installer=$(curl --disable -fsSL --proto '=https' --proto-redir '=https' https://github.com/thyjeff/ku-wl-auto-login/releases/latest/download/install-macos.sh) && sh -c "$installer" && export PATH="$HOME/.local/bin:$PATH"
```

The Linux and macOS installers place `kuwl` in `~/.local/bin`. If a new terminal cannot find it, use `~/.local/bin/kuwl` or add `export PATH="$HOME/.local/bin:$PATH"` to your shell startup file. macOS release binaries use ad hoc signing. If macOS hides the Wi-Fi name, check **System Settings → Privacy & Security → Location Services** and try `kuwl status` again. Automatic sign-in requires a readable KU-WL network name. A newer macOS release may still hide it from the LaunchAgent even when your terminal can read it. In that case use `kuwl watch` from a terminal that can read it. If `kuwl status` still reports a hidden Wi-Fi name, use the campus sign-in page in your browser.

### Windows

Run in PowerShell.

```powershell
$installer = (Invoke-WebRequest -UseBasicParsing 'https://github.com/thyjeff/ku-wl-auto-login/releases/latest/download/install-windows.ps1').Content
if ($installer -is [byte[]]) { $installer = [Text.Encoding]::UTF8.GetString($installer) }
& ([scriptblock]::Create($installer))
```

The installer adds `kuwl.exe` to your user PATH. If you already use the old PowerShell script or Windows says `kuwl` is unrecognized, see [Migrating from the Windows PowerShell script](#migrating-from-the-windows-powershell-script).

## Use

1. Run `kuwl setup` if you still need to add your primary account.
2. Join **KU-WL** in Wi-Fi settings. Run `kuwl status` to check portal detection or `kuwl login` to sign in once.
3. Run `kuwl enable` to watch for KU-WL in the background now and at your next desktop login. On Linux this uses a systemd user service, on macOS a LaunchAgent, and on Windows a per-user scheduled task. On Windows, `kuwl enable` also removes the old `KU-WL-AutoLogin` scheduled tasks if they are still present, so the new watcher takes over automatically. Use `kuwl watch` to keep it in the current terminal. On macOS, background output goes to `~/Library/Logs/kuwl/watch.log`.

| Command | What it does |
| --- | --- |
| `kuwl setup` | Add or update your primary account |
| `kuwl config` | Open account settings in your browser |
| `kuwl config --path` | Show where account IDs and the selected account are saved |
| `kuwl backup` | Open the backup tab to add, update, select, or remove an account |
| `kuwl switch backup` / `kuwl switch primary` | Choose the default account |
| `kuwl status` | Check Wi-Fi and the captive portal without sending credentials |
| `kuwl login` / `kuwl watch` | Sign in once or watch in the foreground |
| `kuwl enable` / `kuwl disable` | Start or remove background login |
| `kuwl update` | Verify and install the latest executable |
| `kuwl usage [YYYY-MM-DD]` | Show measured downloads, uploads, and total for today or a past date |

Background login is self-healing. A failed sign-in no longer stops the watcher: it retries with a growing delay, and the operating system restarts it if the process stops. On Windows the task also checks every five minutes, so a missed logon trigger (for example after Fast Startup) does not require running `kuwl enable` again. Changing an account with `kuwl config` or `kuwl switch` makes the next check immediate.

![KU-WL account settings on Windows with the Seraph ID redacted](docs/images/accounts-windows.png)

Use **Show saved password** in the primary or backup tab to reveal that account’s password. The settings page is accessible only on your computer and closes after ten minutes or when you press **Ctrl+C**. Passwords are saved in the desktop Secret Service keyring on Linux, the login Keychain on macOS, and Windows Credential Manager on Windows. Without saved credentials, `kuwl watch` can prompt for a password and keep it in memory.

The app checks for KU-WL before submitting credentials and verifies HTTPS for `seraph.karunya.edu:1003`. If Windows blocks reading the Wi-Fi name, check **Settings → Privacy & security → Location** for desktop app access.

## Daily data usage

Run `kuwl usage` for today's download, upload, and total. Run `kuwl usage 2026-12-15` to look up a specific date.

The watcher samples your connected KU-WL Wi-Fi adapter while `kuwl watch` or background login is running. It saves daily totals on this device and starts a new day at local midnight. Traffic between samples that straddle midnight is split by elapsed time. Totals are estimates and exclude traffic from before tracking started and during gaps in tracking. Seraph's quota applies to your account and can include usage from other devices.

### Automatic backup at 7.5 GB

Add an account you are authorized to use with `kuwl backup`. When the watcher measures **7.5 GB** of downloads and uploads combined on this device in one local calendar day, it selects the backup for that day. The default account takes over after midnight. If you manually set the backup as the default, that preference stays in effect.

The watcher can end an active session and sign in again when it has a verified logout link from that session. If you signed in elsewhere, restarted the watcher, or Seraph did not provide a logout link, it uses the selected account the next time the portal asks you to sign in. A failed automatic backup sign-in is tried once per watcher run per day. After correcting the backup password, restart the watcher to retry.

## Update an existing install

Run the following with internet access.

```sh
kuwl update
```

The command downloads the latest release for your platform, verifies its SHA-256 checksum, and replaces the executable. It preserves the JSON settings, saved passwords, and background login registration. Restart your watcher after the update, or sign out and back in to let the background task load the new executable.

If your copy predates `kuwl update`, rerun the installer for your platform once. It skips setup when you already have a config. On Windows, stop the watcher if the installer reports that it cannot replace the executable.

### Migrating from the Windows PowerShell script

Open **Windows PowerShell as administrator** under the Windows account that installed the old version. Paste this block while you have internet access. It works in Windows PowerShell 5.1.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $previousTls = [Net.ServicePointManager]::SecurityProtocol
    try {
        [Net.ServicePointManager]::SecurityProtocol = $previousTls -bor [Net.SecurityProtocolType]::Tls12
        $url = 'https://github.com/thyjeff/ku-wl-auto-login/releases/latest/download/install-windows.ps1'
        $installer = (Invoke-WebRequest -UseBasicParsing -Uri $url).Content
        if ($installer -is [byte[]]) { $installer = [Text.Encoding]::UTF8.GetString($installer) }
        & ([scriptblock]::Create($installer)) -MigrateLegacy
    } finally {
        [Net.ServicePointManager]::SecurityProtocol = $previousTls
    }
}
```

If you opened **Command Prompt** as administrator, use this version instead.

```bat
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $installer=(Invoke-WebRequest -UseBasicParsing 'https://github.com/thyjeff/ku-wl-auto-login/releases/latest/download/install-windows.ps1').Content; if ($installer -is [byte[]]) { $installer=[Text.Encoding]::UTF8.GetString($installer) }; & ([scriptblock]::Create($installer)) -MigrateLegacy" && set "PATH=%LOCALAPPDATA%\KUWL\bin;%PATH%"
```

The installer verifies the new executable, then imports and checks your old accounts in Windows Credential Manager before deleting the legacy credential file, known script files, and scheduled tasks. If background login was enabled, the new task takes over. If the saved accounts conflict or the download fails, the old files stay in place.

Once migration finishes, run `kuwl config` to check your accounts. Use `kuwl update` for later standalone releases.

## Build from source

Go 1.26 or later is required for developers. End users can download the executables from [GitHub Releases](https://github.com/thyjeff/ku-wl-auto-login/releases).

```sh
CGO_ENABLED=0 go build -trimpath -o kuwl .
go test ./...
```

The repository contains the Go source and `go.mod`. Go normally stores downloaded dependencies under `GOPATH/pkg/mod`, with `~/go` as the usual default on Linux. Use `go env GOPATH GOMODCACHE` to see where your copy stores them. Keep that cache outside the Git checkout, such as in a sibling `.go` folder in your workspace.

Push a `v*` tag to build and publish the installers, binaries, and checksums after the Linux, macOS, and Windows CI jobs pass.

## Contributors

- [@aldrinmoses7910-debug](https://github.com/aldrinmoses7910-debug) — Windows background-login handoff from legacy scheduled tasks.

## License

MIT
