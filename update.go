package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const releaseDownloads = "https://github.com/thyjeff/ku-wl-auto-login/releases/latest/download/"
const maxBinarySize = 32 << 20

func releaseFiles(goos, arch string) (asset, manifest string, err error) {
	if arch != "amd64" && arch != "arm64" {
		return "", "", fmt.Errorf("no KU-WL release for %s/%s", goos, arch)
	}
	switch goos {
	case "linux":
		return "kuwl-linux-" + arch, "SHA256SUMS", nil
	case "windows":
		return "kuwl-windows-" + arch + ".exe", "SHA256SUMS-windows", nil
	case "darwin":
		return "kuwl-macos-" + arch, "SHA256SUMS-macos", nil
	default:
		return "", "", fmt.Errorf("no KU-WL release for %s/%s", goos, arch)
	}
}

func updateExecutable() error {
	asset, manifest, err := releaseFiles(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	path, err := os.Executable()
	if err != nil {
		return err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			host := req.URL.Hostname()
			if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil ||
				(host != "github.com" && host != "release-assets.githubusercontent.com" && host != "objects.githubusercontent.com") {
				return errors.New("unexpected GitHub release redirect")
			}
			return nil
		},
	}
	changed, err := applyRelease(client, releaseDownloads, asset, manifest, path)
	if err != nil {
		return err
	}
	if !changed {
		fmt.Println("KU-WL is already up to date.")
		return nil
	}
	fmt.Println("Updated KU-WL. Your account settings are preserved.")
	fmt.Println("Restart any running watcher to use this version, or sign out and back in if background login is enabled.")
	return nil
}

func fetchReleaseFile(client *http.Client, url string) (io.ReadCloser, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("could not reach the GitHub release: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GitHub returned HTTP %d for %s", resp.StatusCode, filepath.Base(url))
	}
	return resp.Body, nil
}

func readChecksum(body io.Reader, asset string) ([]byte, error) {
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("could not read release checksums")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	var expected []byte
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 || fields[1] != asset {
			continue
		}
		sum, err := hex.DecodeString(fields[0])
		if expected != nil || err != nil || len(sum) != sha256.Size {
			return nil, fmt.Errorf("invalid checksum for %s", asset)
		}
		expected = sum
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if expected == nil {
		return nil, fmt.Errorf("no checksum for %s in the release", asset)
	}
	return expected, nil
}

func applyRelease(client *http.Client, base, asset, manifest, path string) (bool, error) {
	checksums, err := fetchReleaseFile(client, base+manifest)
	if err != nil {
		return false, err
	}
	expected, err := readChecksum(checksums, asset)
	checksums.Close()
	if err != nil {
		return false, err
	}
	current, err := os.Open(path)
	if err != nil {
		return false, err
	}
	hash := sha256.New()
	_, err = io.Copy(hash, current)
	current.Close()
	if err != nil || bytes.Equal(hash.Sum(nil), expected) {
		return false, err
	}

	work, err := os.MkdirTemp(filepath.Dir(path), ".kuwl-update-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(work)
	stage := filepath.Join(work, asset)
	file, err := os.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		return false, err
	}
	binary, err := fetchReleaseFile(client, base+asset)
	if err != nil {
		file.Close()
		return false, err
	}
	hash.Reset()
	size, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(binary, maxBinarySize+1))
	binary.Close()
	closeErr := file.Close()
	if copyErr != nil {
		return false, copyErr
	}
	if closeErr != nil {
		return false, closeErr
	}
	if size == 0 || size > maxBinarySize || !bytes.Equal(hash.Sum(nil), expected) {
		return false, errors.New("download failed checksum or size verification. Your current executable is unchanged")
	}
	if err := os.Chmod(stage, 0755); err != nil {
		return false, err
	}
	if err := replaceExecutable(stage, path); err != nil {
		return false, err
	}
	return true, nil
}

func replaceExecutable(stage, path string) error {
	if runtime.GOOS != "windows" {
		return os.Rename(stage, path)
	}
	// Windows allows a running executable to be renamed but keeps its image
	// mapped until the process exits. Keep the previous file for this run.
	lock := path + ".update-lock"
	if err := os.Mkdir(lock, 0700); err != nil {
		return fmt.Errorf("could not lock the executable for update: %w", err)
	}
	defer os.Remove(lock)
	previous := path + ".previous"
	if err := os.Remove(previous); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("close any older KU-WL watchers before updating: %w", err)
	}
	if err := os.Rename(path, previous); err != nil {
		return err
	}
	if err := os.Rename(stage, path); err != nil {
		if rollbackErr := os.Rename(previous, path); rollbackErr != nil {
			return fmt.Errorf("update failed: %w. The previous executable is at %s (restore failed: %v)", err, previous, rollbackErr)
		}
		return err
	}
	return nil
}
