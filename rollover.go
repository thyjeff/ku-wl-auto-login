package main

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"golang.org/x/net/html"
)

const dailyBackupThreshold = 7_500_000_000

type loginPlan struct {
	account, slot, day string
	dailyBackup        bool
	usageKnown         bool
}

func planLogin(c config, day string, usage trafficBytes) loginPlan {
	plan := loginPlan{account: c.account(c.Active), slot: c.Active, day: day, usageKnown: true}
	crossedThreshold := usage.Received >= dailyBackupThreshold || usage.Sent >= dailyBackupThreshold-usage.Received
	if c.Backup != "" && c.Active != "backup" && crossedThreshold {
		plan.account, plan.slot, plan.dailyBackup = c.Backup, "backup", true
	}
	return plan
}

func currentLoginPlan(c config) loginPlan {
	day := time.Now().Format(usageDate)
	plan := planLogin(c, day, trafficBytes{})
	if c.Backup == "" || c.Active == "backup" {
		return plan
	}
	path, err := usagePath()
	if err == nil {
		if days, err := readUsage(path); err == nil {
			return planLogin(c, day, days[day])
		}
	}
	// Broken usage history must not disconnect an established connection.
	plan.usageKnown = false
	return plan
}

type watchSession struct {
	account, failedBackupDay, failedBackupID string
	logout                                   *url.URL
	dailyBackup                              bool
}

func (s *watchSession) backupFailed(plan loginPlan) bool {
	return s != nil && plan.dailyBackup && s.failedBackupDay == plan.day && sameCredentialID(s.failedBackupID, plan.account)
}

func (s *watchSession) needsSwitch(plan loginPlan) bool {
	return s != nil && plan.usageKnown && plan.account != "" &&
		!sameCredentialID(s.account, plan.account) && (plan.dailyBackup || s.dailyBackup)
}

var (
	quotedPortalURL = regexp.MustCompile(`["']([^"'<>[:space:]]+)["']`)
	sessionToken    = regexp.MustCompile(`^[0-9a-fA-F]{1,128}$`)
)

func portalLogoutURL(base *url.URL, raw string) *url.URL {
	u, err := base.Parse(html.UnescapeString(raw))
	if err != nil || !trusted(u) || (u.Path != "/logout" && u.Path != "/keepalive") || !sessionToken.MatchString(u.RawQuery) {
		return nil
	}
	// Keepalive and logout use the same session token in the Seraph flow.
	return &url.URL{Scheme: "https", Host: portalHost + ":1003", Path: "/logout", RawQuery: u.RawQuery}
}

func responseLogoutURL(base *url.URL, response *http.Response) *url.URL {
	if location := response.Header.Get("Location"); location != "" {
		if target := portalLogoutURL(base, location); target != nil {
			return target
		}
	}
	page, err := io.ReadAll(io.LimitReader(response.Body, pageLimit))
	if err != nil {
		return nil
	}
	for _, match := range quotedPortalURL.FindAllSubmatch(page, -1) {
		if target := portalLogoutURL(base, string(match[1])); target != nil {
			return target
		}
	}
	return nil
}

func endPortalSession(client *http.Client, checkWiFi func() (bool, error), target *url.URL) error {
	if !trusted(target) || target.Path != "/logout" || !sessionToken.MatchString(target.RawQuery) {
		return errors.New("a verified Seraph logout link is unavailable")
	}
	if ok, err := checkWiFi(); err != nil || !ok {
		return errors.New("KU-WL disconnected before the account switch")
	}
	response, err := client.Get(target.String())
	if err != nil {
		return errors.New("could not end the Seraph session over verified HTTPS")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || (response.StatusCode >= 300 && !redirect(response.StatusCode)) {
		return errors.New("Seraph rejected the logout request")
	}
	return nil
}
