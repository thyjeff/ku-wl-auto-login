package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/zalando/go-keyring"
)

const service = "kuwl-auto-login"

type config struct {
	Primary string `json:"primary"`
	Backup  string `json:"backup,omitempty"`
	Active  string `json:"active"`
}

func (c config) account(slot string) string {
	switch slot {
	case "primary":
		return c.Primary
	case "backup":
		return c.Backup
	}
	return ""
}
func configPath() (string, error) {
	root, err := os.UserConfigDir()
	return filepath.Join(root, "kuwl", "config.json"), err
}
func loadConfig() (config, error) {
	c := config{Active: "primary"}
	path, err := configPath()
	if err != nil {
		return c, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if json.Unmarshal(data, &c) != nil || c.Primary == "" || c.account(c.Active) == "" {
		return c, fmt.Errorf("invalid KU-WL settings in %s", path)
	}
	return c, nil
}
func saveConfig(c config) error {
	path, err := configPath()
	if err != nil {
		return err
	}
	return writeJSON(path, c)
}

func writeJSON(path string, value any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".kuwl-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	err = enc.Encode(value)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
func savedLogin() (*credentials, error) {
	c, err := loadConfig()
	if err != nil || c.Primary == "" {
		return nil, err
	}
	return loginCredentials(c.account(c.Active))
}

func loginCredentials(id string) (*credentials, error) {
	pass, err := savedPassword(id)
	if err != nil {
		return nil, err
	}
	return &credentials{id, pass, true}, nil
}
func savedPassword(id string) (string, error) {
	if id == "" {
		return "", errors.New("add the account before showing its password")
	}
	pass, err := keyring.Get(service, id)
	if err != nil || pass == "" {
		return "", fmt.Errorf("cannot read the saved password from %s. Update the account with kuwl config", credentialStore)
	}
	return pass, nil
}

func update(action, slot, id, pass string) error {
	c, err := loadConfig()
	if err != nil {
		return err
	}
	if slot != "primary" && slot != "backup" {
		return errors.New("choose primary or backup")
	}
	if slot == "backup" && c.Primary == "" {
		return errors.New("run kuwl setup first")
	}
	old := c.account(slot)
	switch action {
	case "switch":
		if old == "" {
			return errors.New("add that account before selecting it")
		}
		c.Active = slot
	case "remove":
		if slot != "backup" || old == "" {
			return errors.New("no backup to remove")
		}
		c.Backup = ""
		c.Active = "primary"
	case "save":
		id = strings.TrimSpace(id)
		if id == "" || pass == "" || strings.ContainsAny(id, "\x00\r\n") {
			return errors.New("enter a Seraph ID and password")
		}
		if slot == "primary" {
			c.Primary = id
		} else {
			c.Backup = id
		}
		if strings.EqualFold(c.Primary, c.Backup) {
			return errors.New("choose a different ID for the backup")
		}
		if err := keyring.Set(service, id, pass); err != nil {
			return fmt.Errorf("cannot save the password in %s. You can use kuwl watch without setup", credentialStore)
		}
	default:
		return errors.New("unknown account action")
	}
	if err := saveConfig(c); err != nil {
		return err
	}
	if old != "" && !sameCredentialID(old, c.account(slot)) {
		if err := keyring.Delete(service, old); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return errors.New("settings saved, but the old keyring entry could not be removed")
		}
	}
	return nil
}

func manage(args []string) error {
	if len(args) > 0 && args[0] == "usage" {
		return showUsage(args[1:])
	}
	switch strings.Join(args, " ") {
	case "setup":
		if imported, err := importLegacy(); imported || err != nil {
			return err
		}
		fmt.Printf("KU-WL • Primary account. Your password will be saved in %s.\n", credentialStore)
		cred, err := prompt()
		if err != nil {
			return err
		}
		if err = update("save", "primary", cred.user, cred.password); err != nil {
			return err
		}
		fmt.Println("Saved. Run kuwl enable for background login, kuwl watch for this terminal, or kuwl backup to add another account.")
		return nil
	case "verify-legacy-migration":
		if runtime.GOOS != "windows" {
			return errors.New("legacy Windows migration is only available on Windows")
		}
		return verifyLegacyMigration()
	case "update":
		return updateExecutable()
	case "config --path":
		path, err := configPath()
		if err == nil {
			fmt.Println(path)
		}
		return err
	case "config", "backup":
		return settingsPage(args[0] == "backup")
	case "switch primary", "switch backup":
		if len(args) != 2 {
			return errors.New("use kuwl switch primary or kuwl switch backup")
		}
		if err := update("switch", args[1], "", ""); err != nil {
			return err
		}
		fmt.Println("Default account set to", args[1]+". The daily usage limit still applies.")
		return nil
	case "enable", "disable":
		return userService(args[0] == "enable")
	}
	flag.Usage()
	return errors.New("invalid command")
}
