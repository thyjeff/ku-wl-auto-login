package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const (
	credentialStore = "macOS Keychain"
	launchdLabel    = "io.github.thyjeff.kuwl"
	managedPlistTag = "<!-- Managed by kuwl -->"
)

var errRedactedSSID = errors.New("macOS hid the Wi-Fi name (<redacted>); on macOS 15.6+ Location Services permission is required to read the active SSID")

func openTerminal() (*os.File, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) }

func promptOutput(tty *os.File) *os.File { return tty }

func openBrowser(address string) error { return exec.Command("/usr/bin/open", address).Run() }

// macOS Keychain generic-password account attributes are case-sensitive.
func sameCredentialID(a, b string) bool { return a == b }

func importLegacy() (bool, error) { return false, nil }

func kuwlInterface() (string, error) {
	ifaces, err := wifiInterfaces()
	if err != nil {
		return "", err
	}
	if len(ifaces) == 0 {
		return "", nil
	}

	var needProfiler bool
	var redacted bool
	var queryErr error

	// Try ipconfig getsummary first: it is fast and avoids scanning neighbor networks.
	for _, iface := range ifaces {
		out, err := runCommandTimeout(5*time.Second, "/usr/sbin/ipconfig", "getsummary", iface)
		if err != nil {
			queryErr = err
			needProfiler = true
			continue
		}
		gotSSID, linkKnown, linkActive, isRedacted := parseIPConfigSummary(out)
		if isRedacted && (!linkKnown || linkActive) {
			redacted = true
			needProfiler = true
			continue
		}
		if gotSSID != "" && (!linkKnown || linkActive) {
			if gotSSID == ssid {
				return iface, nil
			}
			continue
		}
		if linkKnown && !linkActive {
			continue
		}
		needProfiler = true
	}

	if needProfiler {
		out, err := runCommandTimeout(10*time.Second, "/usr/sbin/system_profiler", "SPAirPortDataType", "-detailLevel", "basic", "-json")
		if err != nil {
			if redacted {
				return "", errRedactedSSID
			}
			if queryErr != nil {
				return "", queryErr
			}
			return "", err
		}
		device, sawDefinitive, profRedacted, parseErr := parseSystemProfilerAirPort([]byte(out), ssid)
		if parseErr != nil {
			if redacted {
				return "", errRedactedSSID
			}
			return "", parseErr
		}
		if device != "" {
			return device, nil
		}
		if profRedacted || (redacted && !sawDefinitive) {
			return "", errRedactedSSID
		}
		if sawDefinitive {
			return "", nil
		}
	}

	if redacted {
		return "", errRedactedSSID
	}
	return "", queryErr
}

func runCommandTimeout(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return string(out), err
}

func wifiInterfaces() ([]string, error) {
	out, err := runCommandTimeout(5*time.Second, "/usr/sbin/networksetup", "-listallhardwareports")
	if err != nil {
		return nil, err
	}
	return parseHardwarePorts(out), nil
}

func parseHardwarePorts(out string) []string {
	var devices []string
	inWiFi := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			inWiFi = false
			continue
		}
		if rest, ok := strings.CutPrefix(line, "Hardware Port:"); ok {
			port := strings.TrimSpace(rest)
			inWiFi = port == "Wi-Fi" || port == "AirPort" || strings.HasPrefix(port, "Wi-Fi ")
			continue
		}
		if inWiFi {
			if rest, ok := strings.CutPrefix(line, "Device:"); ok {
				dev := strings.TrimSpace(rest)
				if dev != "" && !strings.ContainsAny(dev, " \t/") {
					devices = append(devices, dev)
				}
				inWiFi = false
			}
		}
	}
	return devices
}

func parseIPConfigSummary(out string) (gotSSID string, linkKnown bool, linkActive bool, redacted bool) {
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimRight(raw, "\r")
		left, right, ok := strings.Cut(line, " : ")
		if !ok {
			continue
		}
		switch strings.TrimSpace(left) {
		case "LinkStatusActive":
			linkKnown = true
			linkActive = strings.EqualFold(strings.TrimSpace(right), "TRUE")
		case "SSID":
			if strings.TrimSpace(right) == "<redacted>" {
				redacted = true
			} else if right != "" {
				gotSSID = right
			}
		}
	}
	return gotSSID, linkKnown, linkActive, redacted
}

type airPortReport struct {
	Data []struct {
		Interfaces []struct {
			Name       string `json:"_name"`
			Status     string `json:"spairport_status_information"`
			CurrentNet *struct {
				Name string `json:"_name"`
			} `json:"spairport_current_network_information"`
		} `json:"spairport_airport_interfaces"`
	} `json:"SPAirPortDataType"`
}

func parseSystemProfilerAirPort(data []byte, targetSSID string) (device string, sawDefinitive bool, redacted bool, err error) {
	var report airPortReport
	if err := json.Unmarshal(data, &report); err != nil {
		return "", false, false, err
	}
	for _, entry := range report.Data {
		for _, iface := range entry.Interfaces {
			if iface.CurrentNet != nil {
				name := iface.CurrentNet.Name
				if strings.TrimSpace(name) == "<redacted>" {
					redacted = true
					continue
				}
				if name != "" && (iface.Status == "" || iface.Status == "spairport_status_connected") {
					if name == targetSSID && iface.Name != "" {
						return iface.Name, true, false, nil
					}
					sawDefinitive = true
					continue
				}
			}
			switch iface.Status {
			case "spairport_status_connected":
				redacted = true
			case "":
			default:
				sawDefinitive = true
			}
		}
	}
	return "", sawDefinitive, redacted, nil
}

func userService(enable bool) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchdLabel+".plist")
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	serviceTarget := domain + "/" + launchdLabel

	current, err := os.ReadFile(plistPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && !strings.Contains(string(current), managedPlistTag) {
		return errors.New("existing LaunchAgent is managed separately")
	}
	missing := errors.Is(err, os.ErrNotExist)

	if !enable {
		if launchdLoaded(serviceTarget) {
			if err := runLaunchctl("bootout", serviceTarget); err != nil && launchdLoaded(serviceTarget) {
				return err
			}
		}
		if !missing {
			if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		fmt.Println("KU-WL background login disabled.")
		return nil
	}

	binPath := filepath.Join(home, ".local", "bin", "kuwl")
	if info, err := os.Stat(binPath); err != nil || info.IsDir() {
		return errors.New("install kuwl in ~/.local/bin first")
	}
	cred, err := savedLogin()
	if err != nil {
		return err
	}
	if cred == nil {
		return errors.New("run kuwl setup first")
	}

	logPath := filepath.Join(home, "Library", "Logs", "kuwl", "watch.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0700); err != nil {
		return err
	}

	plist, err := renderLaunchAgentPlist(binPath, logPath)
	if err != nil {
		return err
	}
	if err := writePrivateFile(plistPath, plist); err != nil {
		return err
	}

	if launchdLoaded(serviceTarget) {
		if err := runLaunchctl("bootout", serviceTarget); err != nil && launchdLoaded(serviceTarget) {
			return err
		}
		for range 20 {
			if !launchdLoaded(serviceTarget) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	_ = exec.Command("/bin/launchctl", "enable", serviceTarget).Run()
	if err := runLaunchctl("bootstrap", domain, plistPath); err != nil {
		return err
	}
	fmt.Println("KU-WL background login enabled.")
	return nil
}

func launchdLoaded(serviceTarget string) bool {
	return exec.Command("/bin/launchctl", "print", serviceTarget).Run() == nil
}

func runLaunchctl(args ...string) error {
	cmd := exec.Command("/bin/launchctl", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func xmlEscape(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// KeepAlive restarts the watcher after a crash or a killed process. A clean
// exit still stops it, so kuwl disable can remove the LaunchAgent for good.
func renderLaunchAgentPlist(binPath, logPath string) ([]byte, error) {
	escBin, err := xmlEscape(binPath)
	if err != nil {
		return nil, err
	}
	escLog, err := xmlEscape(logPath)
	if err != nil {
		return nil, err
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
%s
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>--watch</string>
		<string>--non-interactive</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, managedPlistTag, launchdLabel, escBin, escLog, escLog)
	return []byte(plist), nil
}

func writePrivateFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".kuwl-plist-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func interfaceTraffic(device string) (trafficBytes, error) {
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return trafficBytes{}, err
	}
	data, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBType(unix.NET_RT_IFLIST2), iface.Index)
	if err != nil {
		return trafficBytes{}, err
	}
	return parseInterfaceTraffic(data, iface.Index)
}

func parseInterfaceTraffic(data []byte, index int) (trafficBytes, error) {
	// Darwin provides a native-endian routing message containing 64-bit counters.
	var header unix.IfMsghdr2
	const (
		indexOffset = unsafe.Offsetof(header.Index)
		inOffset    = unsafe.Offsetof(header.Data) + unsafe.Offsetof(header.Data.Ibytes)
		outOffset   = unsafe.Offsetof(header.Data) + unsafe.Offsetof(header.Data.Obytes)
	)
	for len(data) >= 4 {
		size := int(binary.NativeEndian.Uint16(data[:2]))
		if size < 4 || size > len(data) {
			break
		}
		message := data[:size]
		if data[3] == unix.RTM_IFINFO2 && size >= unix.SizeofIfMsghdr2 &&
			int(binary.NativeEndian.Uint16(message[indexOffset:])) == index {
			return trafficBytes{
				binary.NativeEndian.Uint64(message[inOffset:]),
				binary.NativeEndian.Uint64(message[outOffset:]),
			}, nil
		}
		data = data[size:]
	}
	return trafficBytes{}, errors.New("Wi-Fi adapter counters are unavailable")
}
