package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func readLegacyAccounts() (primary, backup credentials, found bool, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return primary, backup, false, err
	}
	data, err := os.ReadFile(filepath.Join(home, ".ku-wl-autologin", ".env"))
	if errors.Is(err, os.ErrNotExist) {
		return primary, backup, false, nil
	}
	if err != nil {
		return primary, backup, false, err
	}
	primary, backup, err = parseLegacyAccounts(string(data))
	return primary, backup, true, err
}

func parseLegacyAccounts(data string) (primary, backup credentials, err error) {
	values := make(map[string]string)
	for _, line := range strings.Split(strings.TrimPrefix(data, "\ufeff"), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && !strings.HasPrefix(key, "#") {
			values[strings.ToUpper(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
	}
	primary = credentials{user: values["SERAPH_ID"], password: values["PASSWORD"]}
	backup = credentials{user: values["BACKUP_SERAPH_ID"], password: values["BACKUP_PASSWORD"]}
	if primary.user == "" || primary.password == "" || (backup.user == "") != (backup.password == "") ||
		strings.EqualFold(primary.user, backup.user) {
		return primary, backup, errors.New("the old settings file is missing an account ID or password, or contains duplicate IDs")
	}
	return primary, backup, nil
}

func verifyLegacyMigration() error {
	primary, backup, found, err := readLegacyAccounts()
	if err != nil || !found {
		return err
	}
	c, err := loadConfig()
	if err != nil {
		return err
	}
	return verifyLegacyAccounts(c, primary, backup)
}

func verifyLegacyAccounts(c config, primary, backup credentials) error {
	for _, old := range []credentials{primary, backup} {
		if old.user == "" {
			continue
		}
		var id string
		switch {
		case strings.EqualFold(c.Primary, old.user):
			id = c.Primary
		case strings.EqualFold(c.Backup, old.user):
			id = c.Backup
		default:
			return errors.New("a legacy account is missing from the new app. The old files were kept")
		}
		password, err := savedPassword(id)
		if err != nil || password != old.password {
			return errors.New("a saved password differs from the legacy installation. The old files were kept")
		}
	}
	return nil
}
