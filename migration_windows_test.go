package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsInstallerMigration(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("migration fixture modifies the disposable CI user's PATH and credential store")
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}

	assets := t.TempDir()
	asset := "kuwl-windows-" + runtime.GOARCH + ".exe"
	exe := filepath.Join(assets, asset)
	goExe := filepath.Join(runtime.GOROOT(), "bin", "go.exe")
	build := exec.Command(goExe, "build", "-trimpath", "-o", exe, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build installer fixture: %v\n%s", err, output)
	}
	binary, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf("%x  %s\n", sha256.Sum256(binary), asset)
	if err := os.WriteFile(filepath.Join(assets, "SHA256SUMS-windows"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	installer, err := os.ReadFile("install-windows.ps1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "install-windows.ps1"), installer, 0600); err != nil {
		t.Fatal(err)
	}
	powershell := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.Command(powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", filepath.Join("scripts", "test-windows-migration.ps1"), "-Assets", assets)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("legacy migration fixture: %v\n%s", err, output)
	}
}
