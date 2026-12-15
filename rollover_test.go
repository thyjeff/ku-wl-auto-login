package main

import (
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

func TestDailyBackupSelection(t *testing.T) {
	c := config{Primary: "one", Backup: "two", Active: "primary"}
	const today = "2026-12-15"
	const tomorrow = "2026-12-16"

	if p := planLogin(c, today, trafficBytes{6_500_000_000, 999_999_999}); p.account != c.Primary || p.dailyBackup {
		t.Fatal("switched before the threshold")
	}
	if p := planLogin(c, today, trafficBytes{6_500_000_000, 1_000_000_000}); p.account != c.Backup || !p.dailyBackup {
		t.Fatal("did not switch at the combined threshold")
	}
	if p := planLogin(c, tomorrow, trafficBytes{}); p.account != c.Primary || p.dailyBackup {
		t.Fatal("did not restore the default on the next day")
	}
	c.Active = "backup"
	if p := planLogin(c, tomorrow, trafficBytes{}); p.account != c.Backup || p.dailyBackup {
		t.Fatal("overrode a manually selected backup")
	}
	c.Active, c.Backup = "primary", ""
	if p := planLogin(c, today, trafficBytes{Received: dailyBackupThreshold}); p.account != c.Primary || p.dailyBackup {
		t.Fatal("selected a missing backup")
	}
}

func TestWatcherSwitchesAccounts(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	if runtime.GOOS == "darwin" {
		t.Setenv("HOME", dir)
	}
	keyring.MockInit()
	defer keyring.MockRestore()
	for _, entry := range []struct{ slot, id string }{{"primary", "one"}, {"backup", "two"}} {
		if err := update("save", entry.slot, entry.id, "fixture-password"); err != nil {
			t.Fatal(err)
		}
	}
	historyPath, err := usagePath()
	if err != nil {
		t.Fatal(err)
	}
	today := time.Now().Format(usageDate)
	setUsage := func(used uint64) {
		t.Helper()
		if err := writeJSON(historyPath, dailyUsage{today: {Received: used}}); err != nil {
			t.Fatal(err)
		}
	}
	checkWiFi := func() (bool, error) { return true, nil }
	initialLogout, _ := url.Parse(testPortal + "/logout?1111")
	session := &watchSession{account: "one", logout: initialLogout}
	client := newClient()
	isOnline := true
	var expectedUser, expectedLogout string
	var logouts, posts int
	client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.String() == onlineURL:
			if isOnline {
				return reply(r, 204, ""), nil
			}
			return reply(r, 200, ""), nil
		case r.URL.String() == probes[0]:
			return reply(r, 302, "", "Location", testPortal+"/login"), nil
		case r.URL.String() == testPortal+"/login":
			return reply(r, 200, `<form action="/fgtauth"><input name="password" type="password"></form>`), nil
		case r.URL.String() == testPortal+"/fgtauth":
			if r.Method != "POST" || r.ParseForm() != nil || r.Form.Get("username") != expectedUser || r.Form.Get("password") != "fixture-password" {
				t.Fatal("unexpected login request")
			}
			isOnline = true
			posts++
			return reply(r, 302, "", "Location", "/keepalive?2222"), nil
		case r.URL.Host == portalHost+":1003" && r.URL.Path == "/logout":
			if r.Method != "GET" || r.URL.RawQuery != expectedLogout {
				t.Fatal("unexpected logout request")
			}
			isOnline = false
			logouts++
			return reply(r, 200, ""), nil
		default:
			t.Fatal("unexpected request")
			return nil, nil
		}
	})

	runStep := func() string {
		t.Helper()
		var creds *credentials
		message, err, stop := step(client, checkWiFi, false, false, &creds, session)
		if err != nil || stop {
			t.Fatalf("watch step failed: %v", err)
		}
		return message
	}
	setUsage(dailyBackupThreshold - 1)
	runStep()
	if posts != 0 || logouts != 0 {
		t.Fatal("switched before the threshold")
	}
	setUsage(dailyBackupThreshold)
	expectedUser, expectedLogout = "two", "1111"
	if message := runStep(); posts != 1 || logouts != 1 || !strings.Contains(message, "backup account for today") {
		t.Fatal("did not switch to backup")
	}
	runStep()
	if posts != 1 || logouts != 1 {
		t.Fatal("switched again during the same day")
	}

	// The new day's bucket starts at zero while yesterday's total is retained.
	if err := writeJSON(historyPath, dailyUsage{"2000-01-01": {Received: dailyBackupThreshold}}); err != nil {
		t.Fatal(err)
	}
	expectedUser, expectedLogout = "one", "2222"
	if message := runStep(); posts != 2 || logouts != 2 || !strings.Contains(message, "primary account") {
		t.Fatal("did not return to the primary account")
	}

	setUsage(dailyBackupThreshold)
	session = &watchSession{} // Session started in a browser or before this watcher.
	if message := runStep(); posts != 2 || logouts != 2 || !strings.Contains(message, "Waiting") {
		t.Fatal("disrupted an existing session without a logout link")
	}
}

func TestPortalLogoutRejectsOtherOrigins(t *testing.T) {
	base, _ := url.Parse(testPortal + "/fgtauth")
	for _, value := range []string{
		"https://example.invalid/logout?abcd",
		"http://seraph.karunya.edu:1003/keepalive?abcd",
		"/logout?abcd&second=secret",
		"/other/keepalive?abcd",
	} {
		if portalLogoutURL(base, value) != nil {
			t.Errorf("accepted invalid logout target %q", value)
		}
	}
	if target := portalLogoutURL(base, "/keepalive?ABCD"); target == nil || target.String() != testPortal+"/logout?ABCD" {
		t.Fatalf("could not read a verified logout link: %v", target)
	}
}
