# KU-WL Auto Login

Automatically sign in to Karunya’s **KU-WL** Wi-Fi captive portal with your Seraph account. Standalone builds are available for x64 and ARM64 on Linux, macOS, and Windows.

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
& ([scriptblock]::Create((Invoke-WebRequest -UseBasicParsing 'https://github.com/thyjeff/ku-wl-auto-login/releases/latest/download/install-windows.ps1').Content))
```

The installer adds `kuwl.exe` to your user PATH. If setup detects an existing PowerShell installation, it imports the primary and backup accounts into Windows Credential Manager. See [Migrating from the Windows PowerShell script](#migrating-from-the-windows-powershell-script).

## Use

1. Run `kuwl setup` if you still need to add your primary account.
2. Join **KU-WL** in Wi-Fi settings. Run `kuwl status` to check portal detection or `kuwl login` to sign in once.
3. Run `kuwl enable` to watch for KU-WL in the background now and at your next desktop login. On Linux this uses a systemd user service, on macOS a LaunchAgent, and on Windows a per-user scheduled task. Use `kuwl watch` to keep it in the current terminal. On macOS, background output goes to `~/Library/Logs/kuwl/watch.log`.

| Command | What it does |
| --- | --- |
| `kuwl setup` | Add or update your primary account |
| `kuwl config` | Open account settings in your browser |
| `kuwl config --path` | Show where account IDs and the selected account are saved |
| `kuwl backup` | Open the backup tab to add, update, select, or remove an account |
| `kuwl switch backup` / `kuwl switch primary` | Choose the account for the next sign-in |
| `kuwl status` | Check Wi-Fi and the captive portal without sending credentials |
| `kuwl login` / `kuwl watch` | Sign in once or watch in the foreground |
| `kuwl enable` / `kuwl disable` | Start or remove background login |
| `kuwl update` | Verify and install the latest executable |

Use **Show saved password** in the primary or backup tab to reveal that account’s password. The settings page is accessible only on your computer and closes after ten minutes or when you press **Ctrl+C**. Passwords are saved in the desktop Secret Service keyring on Linux, the login Keychain on macOS, and Windows Credential Manager on Windows. Without saved credentials, `kuwl watch` can prompt for a password and keep it in memory.

The app checks for KU-WL before submitting credentials and verifies HTTPS for `seraph.karunya.edu:1003`. Account selection is manual. If Windows blocks reading the Wi-Fi name, check **Settings → Privacy & security → Location** for desktop app access.

## Update an existing install

Run the following with internet access.

```sh
kuwl update
```

The command downloads the latest release for your platform, verifies its SHA-256 checksum, and replaces the executable. It preserves the JSON settings, saved passwords, and background login registration. Restart your watcher after the update, or sign out and back in to let the background task load the new executable.

If your copy predates `kuwl update`, rerun the installer for your platform once. It skips setup when you already have a config. On Windows, stop the watcher if the installer reports that it cannot replace the executable.

### Migrating from the Windows PowerShell script

1. Run the Windows installer above in PowerShell as the same Windows user. On the first setup, it imports your primary and backup credentials.
2. Check the accounts with `kuwl config`. Run the old script’s `-Uninstall` command from an administrator PowerShell prompt to remove its scheduled tasks. You can also disable the tasks **KU-WL-AutoLogin** and **KU-WL-AutoLogin-WiFiEvent** in Task Scheduler.
3. Run `kuwl enable` in your normal Windows user session. The old `.env` stays in `%USERPROFILE%\.ku-wl-autologin` for rollback and contains plaintext passwords. You can remove it after verifying the import.

The original PowerShell script remains available for legacy installs. Its `-Update` command updates that script. The standalone app uses `kuwl update`.

## Build from source

Go 1.26 or later is required for developers. End users can download the executables from [GitHub Releases](https://github.com/thyjeff/ku-wl-auto-login/releases).

```sh
CGO_ENABLED=0 go build -trimpath -o kuwl .
go test ./...
```

Push a `v*` tag to build and publish the installers, binaries, and checksums after the Linux, macOS, and Windows CI jobs pass.

## License

MIT
