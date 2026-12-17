package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mdlayher/wifi"
)

const credentialStore = "desktop keyring"

func openTerminal() (*os.File, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) }

func openBrowser(address string) error { return exec.Command("xdg-open", address).Run() }

func kuwlInterface() (string, error) {
	conn, err := wifi.New()
	if err != nil {
		return "", err
	}
	defer conn.Close()
	interfaces, err := conn.Interfaces()
	if err != nil {
		return "", err
	}
	var scanErr error
	for _, iface := range interfaces {
		bss, err := conn.BSS(iface)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				scanErr = err
			}
			continue
		}
		if bss.Status == wifi.BSSStatusAssociated && bss.SSID == ssid {
			return iface.Name, nil
		}
	}
	return "", scanErr
}

func userService(enable bool) error {
	const unit = "kuwl.service"
	root, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	path := filepath.Join(root, "systemd", "user", unit)
	ctl := func(args ...string) error {
		cmd := exec.Command("systemctl", append([]string{"--user"}, args...)...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	const contents = `# Managed by kuwl
[Unit]
Description=KU-WL automatic sign-in

[Service]
ExecStart=%h/.local/bin/kuwl watch
Restart=always
RestartSec=20s

[Install]
WantedBy=default.target
`
	current, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && !strings.HasPrefix(string(current), "# Managed by kuwl\n") {
		return errors.New("existing kuwl.service is managed separately")
	}
	if !enable {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err := ctl("disable", "--now", unit); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		return ctl("daemon-reload")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(home, ".local/bin/kuwl")); err != nil {
		return errors.New("install kuwl in ~/.local/bin first")
	}
	cred, err := savedLogin()
	if err != nil {
		return err
	}
	if cred == nil {
		return errors.New("run kuwl setup first")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if string(current) != contents {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			return err
		}
	}
	if err := ctl("daemon-reload"); err != nil {
		return err
	}
	return ctl("enable", "--now", unit)
}

func importLegacy() (bool, error) { return false, nil }

func sameCredentialID(a, b string) bool { return a == b }

func promptOutput(tty *os.File) *os.File { return tty }

func interfaceTraffic(device string) (trafficBytes, error) {
	stats := filepath.Join("/sys/class/net", device, "statistics")
	read := func(name string) (uint64, error) {
		data, err := os.ReadFile(filepath.Join(stats, name))
		if err != nil {
			return 0, err
		}
		return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	}
	received, err := read("rx_bytes")
	if err != nil {
		return trafficBytes{}, err
	}
	sent, err := read("tx_bytes")
	return trafficBytes{received, sent}, err
}
