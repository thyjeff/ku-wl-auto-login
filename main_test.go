package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const testPortal = "https://seraph.karunya.edu:1003"

type transportFunc func(*http.Request) (*http.Response, error)

func (fn transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func reply(r *http.Request, code int, body string, headers ...string) *http.Response {
	res := &http.Response{StatusCode: code, Header: make(http.Header),
		Body: io.NopCloser(strings.NewReader(body)), Request: r}
	for i := 0; i < len(headers); i += 2 {
		res.Header.Add(headers[i], headers[i+1])
	}
	return res
}

func TestLoginFlow(t *testing.T) {
	client := newClient()
	var got []string
	client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		got = append(got, r.Method+" "+r.URL.String())
		var res *http.Response
		switch r.URL.String() {
		case onlineURL:
			if len(got) == 1 {
				res = reply(r, 200, "not online")
			} else {
				res = reply(r, 204, "")
			}
		case probes[0]:
			res = reply(r, 302, "", "Location", testPortal+"/start")
		case testPortal + "/start":
			res = reply(r, 302, "", "Location", "/login", "Set-Cookie", "challenge=test; Secure; Path=/")
		case testPortal + "/login":
			res = reply(r, 200, `<form action="/fgtauth"><input value="one&amp;two" name="magic" type="hidden"><input name="password" type="password"></form>`)
		case testPortal + "/fgtauth":
			if r.Method != http.MethodPost || r.ParseForm() != nil || r.Form.Get("username") != "student" ||
				r.Form.Get("password") != "test+password&123" || r.Form.Get("magic") != "one&two" {
				t.Fatal("incorrect login request")
			}
			if cookie, err := r.Cookie("challenge"); err != nil || cookie.Value != "test" {
				t.Fatal("portal challenge cookie was not preserved")
			}
			res = reply(r, 307, "", "Location", "https://example.invalid/redirect")
		default:
			t.Fatalf("unexpected request to %s", r.URL)
		}
		return res, nil
	})
	creds := &credentials{user: "student", password: "test+password&123"}
	message, err, _ := step(client, func() (bool, error) { return true, nil }, false, true, &creds, nil)
	if err != nil || message != "Signed in on KU-WL." || len(got) != 6 {
		t.Fatalf("unexpected result: %q, %v (%v)", message, err, got)
	}
}

func TestUntrustedPortalURLs(t *testing.T) {
	for _, addr := range []string{
		"http://seraph.karunya.edu:1003/login", "https://seraph.karunya.edu/login",
		"https://seraph.karunya.edu.example.invalid:1003/login",
		"https://user@seraph.karunya.edu:1003/login",
	} {
		t.Run(addr, func(t *testing.T) {
			client := newClient()
			client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() != probes[0] {
					t.Fatalf("followed untrusted redirect: %s", r.URL)
				}
				return reply(r, 302, "", "Location", addr), nil
			})
			if u := portalFromProbe(client, probes[0]); u != nil {
				t.Fatalf("accepted %s", u)
			}
		})
	}
}

func TestPortalLinkInInterceptionPage(t *testing.T) {
	client := newClient()
	client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		return reply(r, 511, `<a href="`+testPortal+`/login">Sign in</a>`), nil
	})
	if u := portalFromProbe(client, probes[0]); u == nil || u.String() != testPortal+"/login" {
		t.Fatalf("unexpected portal link: %v", u)
	}
}

func TestUntrustedFormAction(t *testing.T) {
	base, _ := url.Parse(testPortal + "/login")
	form := strings.NewReader(`<form action="//example.invalid/login"><input name="password" type="password"></form>`)
	if _, _, err := parseLogin(form, base); err == nil {
		t.Fatal("accepted external form action")
	}
}

func TestNoNetworkRequestsOffKUWL(t *testing.T) {
	client := newClient()
	client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("made request off KU-WL: %s", r.URL)
		return nil, nil
	})
	var creds *credentials
	if _, err, _ := step(client, func() (bool, error) { return false, nil }, false, true, &creds, nil); err == nil {
		t.Fatal("reported success off KU-WL")
	}
	base, _ := url.Parse(testPortal + "/login")
	if _, err := signIn(client, func() (bool, error) { return false, nil }, base, make(url.Values), &credentials{}); err == nil {
		t.Fatal("did not catch Wi-Fi disconnect before submitting the form")
	}
}

func TestLoginRequiresVerifiedInternet(t *testing.T) {
	client := newClient()
	client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		return reply(r, 200, "login form again"), nil
	})
	target, _ := url.Parse(testPortal + "/fgtauth")
	if _, err := signIn(client, func() (bool, error) { return true, nil }, target, make(url.Values), &credentials{}); err == nil {
		t.Fatal("accepted form response as proof of login")
	}
}

func TestWatchRetriesAfterFatalError(t *testing.T) {
	delay := watchInterval
	delay = retryDelay(delay, true)
	if delay != retryMinInterval {
		t.Fatalf("first retry after a fatal error was %v, want %v", delay, retryMinInterval)
	}
	for range 20 {
		delay = retryDelay(delay, true)
	}
	if delay != retryMaxInterval {
		t.Fatalf("retry interval grew to %v, want %v", delay, retryMaxInterval)
	}
	if got := retryDelay(delay, false); got != watchInterval {
		t.Fatalf("successful check kept a %v delay, want %v", got, watchInterval)
	}
}

func TestClientRejectsUntrustedCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request reached a server with an untrusted certificate")
	}))
	defer server.Close()
	client := newClient()
	defer client.CloseIdleConnections()
	if res, err := client.Get(server.URL); err == nil {
		res.Body.Close()
		t.Fatal("accepted untrusted TLS certificate")
	}
}
