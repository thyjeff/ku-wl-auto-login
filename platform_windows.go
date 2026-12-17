package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"github.com/zalando/go-keyring"
	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

const credentialStore = "Windows Credential Manager"

var (
	wlan      = windows.NewLazySystemDLL("wlanapi.dll")
	wlanOpen  = wlan.NewProc("WlanOpenHandle")
	wlanClose = wlan.NewProc("WlanCloseHandle")
	wlanEnum  = wlan.NewProc("WlanEnumInterfaces")
	wlanQuery = wlan.NewProc("WlanQueryInterface")
	wlanFree  = wlan.NewProc("WlanFreeMemory")
)

type wlanInterface struct {
	ID          windows.GUID
	Description [256]uint16
	State       uint32
}

type wlanInterfaces struct {
	Count, Index uint32
	First        wlanInterface
}

// Prefix of WLAN_CONNECTION_ATTRIBUTES, through the DOT11_SSID.
type wlanConnection struct {
	State, Mode uint32
	Profile     [256]uint16
	SSIDLength  uint32
	SSID        [32]byte
}

func kuwlInterface() (string, error) {
	const (
		interfaceConnected = 1
		currentConnection  = 7
	)
	var version uint32
	var handle windows.Handle
	if code, _, _ := wlanOpen.Call(2, 0, uintptr(unsafe.Pointer(&version)), uintptr(unsafe.Pointer(&handle))); code != 0 {
		if code == uintptr(windows.ERROR_SERVICE_NOT_ACTIVE) {
			return "", nil
		}
		return "", syscall.Errno(code)
	}
	defer wlanClose.Call(uintptr(handle), 0)

	var interfaces *wlanInterfaces
	if code, _, _ := wlanEnum.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(&interfaces))); code != 0 {
		return "", syscall.Errno(code)
	}
	defer wlanFree.Call(uintptr(unsafe.Pointer(interfaces)))
	var queryErr error
	for _, iface := range unsafe.Slice(&interfaces.First, interfaces.Count) {
		if iface.State != interfaceConnected {
			continue
		}
		var size uint32
		var connection *wlanConnection
		code, _, _ := wlanQuery.Call(uintptr(handle), uintptr(unsafe.Pointer(&iface.ID)), currentConnection, 0,
			uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&connection)), 0)
		if code != 0 {
			if code == uintptr(windows.ERROR_ACCESS_DENIED) {
				queryErr = errors.New("allow desktop apps to access Location in Windows settings to read the Wi-Fi name")
			} else {
				queryErr = syscall.Errno(code)
			}
			continue
		}
		connected := uintptr(size) >= unsafe.Sizeof(*connection) && connection.State == interfaceConnected &&
			connection.SSIDLength == uint32(len(ssid)) && string(connection.SSID[:len(ssid)]) == ssid
		wlanFree.Call(uintptr(unsafe.Pointer(connection)))
		if connected {
			return iface.ID.String(), nil
		}
	}
	return "", queryErr
}

func openTerminal() (*os.File, error) {
	// ReadPassword needs a real Windows console input handle.
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, errors.New("console input unavailable")
	}
	return os.OpenFile("CONIN$", os.O_RDWR, 0)
}

func openBrowser(address string) error {
	return windows.ShellExecute(0, windows.StringToUTF16Ptr("open"), windows.StringToUTF16Ptr(address), nil, nil, windows.SW_SHOWNORMAL)
}

func sameCredentialID(a, b string) bool { return strings.EqualFold(a, b) }

func importLegacy() (bool, error) {
	c, err := loadConfig()
	if err != nil || c.Primary != "" {
		return false, err
	}
	primary, backup, found, err := readLegacyAccounts()
	if err != nil || !found {
		return false, err
	}
	c.Primary, c.Backup = primary.user, backup.user
	primaryPassword, backupPassword := primary.password, backup.password
	if err := keyring.Set(service, c.Primary, primaryPassword); err != nil {
		return false, errors.New("could not import the primary password into Windows Credential Manager")
	}
	if c.Backup != "" {
		if err := keyring.Set(service, c.Backup, backupPassword); err != nil {
			_ = keyring.Delete(service, c.Primary)
			return false, errors.New("could not import the backup password into Windows Credential Manager")
		}
	}
	if err := saveConfig(c); err != nil {
		_ = keyring.Delete(service, c.Primary)
		if c.Backup != "" {
			_ = keyring.Delete(service, c.Backup)
		}
		return false, err
	}
	fmt.Println("Imported existing Windows accounts. Run kuwl config to review them.")
	fmt.Println("Uninstall the old PowerShell scheduled tasks before running kuwl enable. The old .env file still contains passwords.")
	return true, nil
}

func encodePowerShell(script string) string {
	units := utf16.Encode([]rune(script))
	data := make([]byte, 2*len(units))
	for i, unit := range units {
		binary.LittleEndian.PutUint16(data[i*2:], unit)
	}
	return base64.StdEncoding.EncodeToString(data)
}

const userServiceHeader = `
$ErrorActionPreference = 'Stop'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$name = "KUWL-$sid"
$existing = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
`

// userServiceScript builds the PowerShell passed to -EncodedCommand. Keeping
// it separate from userService makes the scheduled-task handoff testable.
func userServiceScript(enable bool) string {
	script := userServiceHeader
	if !enable {
		return script + `
if ($existing) {
    if ($existing.State -eq 'Running') { Stop-ScheduledTask -InputObject $existing }
    Unregister-ScheduledTask -InputObject $existing -Confirm:$false
}
Write-Output 'KU-WL background login disabled.'
`
	}
	return script + `
# Take over from the old PowerShell watcher instead of refusing to enable.
# Two watchers would create duplicate FortiGate sessions and fight over the
# captive portal, so remove the legacy tasks after checking their owner.
$legacy = @(Get-ScheduledTask -TaskName @('KU-WL-AutoLogin','KU-WL-AutoLogin-WiFiEvent') -TaskPath '\' -ErrorAction SilentlyContinue)
foreach ($task in $legacy) {
    if (-not $task) { continue }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $owner = $task.Principal.UserId
    if ($owner -and $owner -ne $sid -and $owner -ne $identity.Name -and $owner -ne $env:USERNAME) {
        try { $owner = ([Security.Principal.NTAccount]$owner).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
        if ($owner -ne $sid) { throw "Legacy task $($task.TaskName) belongs to another Windows user. Remove it manually before enabling this watcher." }
    }
    if (-not $owner) {
        $action = (($task.Actions | ForEach-Object { $_.Execute; $_.Arguments }) -join ' ')
        $profilePath = (Join-Path $env:USERPROFILE '.ku-wl-autologin') + '\'
        $legacyCopy = Join-Path $env:USERPROFILE 'ku-wl-auto-login.ps1'
        if ($action.IndexOf($profilePath, [StringComparison]::OrdinalIgnoreCase) -lt 0 -and
            $action.IndexOf($legacyCopy, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
            throw "Could not verify ownership of legacy task $($task.TaskName). Remove it manually before enabling this watcher."
        }
    }
    if ($task.State -in @('Running','Queued')) { Stop-ScheduledTask -InputObject $task -ErrorAction SilentlyContinue }
    Disable-ScheduledTask -InputObject $task | Out-Null
    try {
        Unregister-ScheduledTask -InputObject $task -Confirm:$false
        Write-Output "Removed legacy task $($task.TaskName)."
    } catch {
        # Disabled is enough to stop the old watcher; leave removal to the
        # user instead of blocking the new watcher on permissions.
        Write-Warning "Could not remove legacy task $($task.TaskName); it is disabled."
    }
}
if ($existing -and $existing.State -eq 'Running') { Stop-ScheduledTask -InputObject $existing }
$action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'powershell.exe') -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand ' + $env:KUWL_TASK_COMMAND)
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $sid
# Re-check every five minutes so a missed logon trigger (fast startup, a
# sign-out, or a watcher that stopped) restores background login on its own.
$trigger.Repetition.Interval = 'PT5M'
$principal = New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -Hidden -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $name -TaskPath '\'
Write-Output 'KU-WL background login enabled.'
`
}

func userService(enable bool) error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	payload := ""
	if enable {
		cred, err := savedLogin()
		if err != nil {
			return err
		}
		if cred == nil {
			return errors.New("run kuwl setup first")
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
		logPath, err := configPath()
		if err != nil {
			return err
		}
		payload = encodePowerShell("& " + quote(exe) + " --watch --non-interactive *> " + quote(filepath.Join(filepath.Dir(logPath), "watch.log")))
	}
	cmd := exec.Command(filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(userServiceScript(enable)))
	cmd.Env = append(os.Environ(), "KUWL_TASK_COMMAND="+payload)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func promptOutput(*os.File) *os.File { return os.Stderr }

func interfaceTraffic(device string) (trafficBytes, error) {
	guid, err := windows.GUIDFromString(device)
	if err != nil {
		return trafficBytes{}, err
	}
	var table *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(windows.MibIfTableNormal, &table); err != nil {
		return trafficBytes{}, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	rows := unsafe.Slice(&table.Table[0], table.NumEntries)
	for i := range rows {
		row := &rows[i]
		if row.InterfaceGuid == guid {
			return trafficBytes{row.InOctets, row.OutOctets}, nil
		}
	}
	return trafficBytes{}, errors.New("Wi-Fi adapter counters are unavailable")
}
