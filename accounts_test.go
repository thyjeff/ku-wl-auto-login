package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestSettings(t *testing.T) {
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)
	t.Setenv("APPDATA", configHome)
	if runtime.GOOS == "darwin" {
		t.Setenv("HOME", configHome)
	}
	keyring.MockInit()
	defer keyring.MockRestore()
	const host = "127.0.0.1:5000"
	const origin = "http://" + host
	h := settingsHandler(host, "/secret/")
	request := func(method, path, source string, form url.Values, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", source)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("status %d, expected %d", w.Code, want)
		}
		return w.Body.String()
	}
	request("GET", "/", "", nil, 404)
	const path = "/secret/?slot=backup"
	if err := update("save", "primary", "one", "test-secret"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"id": {"two"}, "password": {"test-secret-2"}, "action": {"save"}}
	request("POST", path, "https://example.invalid", form, 403)
	request("POST", path, origin, form, 303)
	body := request("GET", path, "", nil, 200)
	if !strings.Contains(body, "Use backup for next sign-in") || strings.Contains(body, "test-secret") {
		t.Fatal("unexpected settings page")
	}
	reveal := url.Values{"action": {"reveal"}}
	request("POST", path, "https://example.invalid", reveal, 403)
	body = request("POST", path, origin, reveal, 200)
	if !strings.Contains(body, "test-secret-2") || strings.Contains(body, ">test-secret<") {
		t.Fatal("incorrect account password revealed")
	}
	body = request("POST", "/secret/?slot=primary", origin, reveal, 200)
	if !strings.Contains(body, ">test-secret<") || strings.Contains(body, "test-secret-2") {
		t.Fatal("incorrect primary password revealed")
	}
	if strings.Contains(request("GET", path+"&action=reveal", "", nil, 200), "test-secret") {
		t.Fatal("GET returned a password")
	}

	file, _ := configPath()
	data, err := os.ReadFile(file)
	if err != nil || strings.Contains(string(data), "test-secret") {
		t.Fatal("unexpected config content")
	}
	if info, err := os.Stat(file); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatal("config permissions")
	}
	check := func(user string) {
		t.Helper()
		creds, err := savedLogin()
		if err != nil || creds == nil || creds.user != user {
			t.Fatalf("expected %s, err %v", user, err)
		}
	}
	check("one")
	request("POST", path, origin, url.Values{"action": {"switch"}}, 303)
	check("two")
	request("POST", path, origin, url.Values{"action": {"remove"}}, 303)
	check("one")
	if _, err := keyring.Get(service, "two"); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatal("backup password retained")
	}
}
func TestPortalDiscovery(t *testing.T) {
	for _, body := range []string{`<script>window.location="https://seraph.karunya.edu:1003/fgtauth?abc"</script>`, `<meta http-equiv="refresh" content="0; url=https://seraph.karunya.edu:1003/fgtauth?abc">`, "no link"} {
		client := newClient()
		verified := false
		client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" {
				t.Fatal("status submitted credentials")
			}
			if r.URL.Hostname() == portalHost {
				want := testPortal + "/fgtauth?abc"
				if body == "no link" {
					want = portalBase
				}
				if r.URL.String() != want {
					t.Fatalf("expected %s, got %s", want, r.URL)
				}
				verified = true
				return reply(r, 200, `<form><input type="password" name="password"></form>`), nil
			}
			return reply(r, 200, body), nil
		})
		var creds *credentials
		_, err, _ := step(client, func() (bool, error) { return true, nil }, true, true, &creds)
		if err != nil || !verified {
			t.Fatalf("portal discovery failed: %v", err)
		}
	}
}
