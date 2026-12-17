package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/term"
)

const (
	ssid       = "KU-WL"
	portalBase = "https://seraph.karunya.edu:1003/"
	portalHost = "seraph.karunya.edu"
	onlineURL  = "https://connectivitycheck.gstatic.com/generate_204"
	pageLimit  = 256 << 10
)

var probes = []string{
	"http://connectivitycheck.gstatic.com/generate_204",
	"http://detectportal.firefox.com/canonical.html",
	"http://www.msftconnecttest.com/connecttest.txt",
	"http://www.msftconnecttest.com/redirect",
	"http://captive.apple.com/hotspot-detect.html",
}

func newClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Timeout: 6 * time.Second,
		Jar:     jar,
		// Don't use a configured proxy or automatically replay a POST on redirect.
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func trusted(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && strings.EqualFold(u.Hostname(), portalHost) &&
		u.Port() == "1003" && u.User == nil && u.Opaque == ""
}

func online(client *http.Client) bool {
	r, err := client.Get(onlineURL)
	if err != nil {
		return false
	}
	defer r.Body.Close()
	return r.StatusCode == http.StatusNoContent
}

func parsePage(body io.Reader) (*html.Node, error) {
	data, err := io.ReadAll(io.LimitReader(body, pageLimit+1))
	if err != nil || len(data) > pageLimit {
		return nil, errors.New("could not read portal page (unavailable or too large)")
	}
	return html.Parse(strings.NewReader(string(data)))
}

// first walks the parsed page in document order, stopping at the first match.
func first(n *html.Node, match func(*html.Node) bool) *html.Node {
	if n.Type == html.ElementNode && match(n) {
		return n
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if found := first(c, match); found != nil {
			return found
		}
	}
	return nil
}

func attr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}

func redirect(code int) bool {
	switch code {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

// Read script and meta-refresh destinations without executing portal code.
var portalLink = regexp.MustCompile(`(?i)https://seraph[.]karunya[.]edu:1003/[^[:space:]"'<>]*`)

func portalFromProbe(client *http.Client, probe string) *url.URL {
	r, err := client.Get(probe)
	if err != nil {
		return nil
	}
	defer r.Body.Close()
	if redirect(r.StatusCode) {
		u, err := r.Location()
		if err == nil && trusted(u) {
			return u
		}
		return nil
	}
	// Some captive portals return a page linking to the login instead of a 302.
	if r.StatusCode != 200 && r.StatusCode != 511 && r.StatusCode != 403 {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, pageLimit))
	if err != nil {
		return nil
	}
	for _, raw := range portalLink.FindAllString(string(data), -1) {
		if u, err := url.Parse(html.UnescapeString(raw)); err == nil && trusted(u) {
			return u
		}
	}
	return nil
}

func discover(client *http.Client) *url.URL {
	for _, probe := range probes {
		if u := portalFromProbe(client, probe); u != nil {
			return u
		}
	}
	base, _ := url.Parse(portalBase)
	return base
}

func parseLogin(body io.Reader, base *url.URL) (*url.URL, url.Values, error) {
	page, err := parsePage(body)
	if err != nil {
		return nil, nil, err
	}
	form := first(page, func(n *html.Node) bool {
		return n.Data == "form" && first(n, func(input *html.Node) bool {
			return input.Data == "input" && strings.EqualFold(attr(input, "type"), "password") &&
				attr(input, "name") == "password"
		}) != nil
	})
	if form == nil {
		return nil, nil, errors.New("the portal did not return a recognized login form")
	}
	target, err := base.Parse(attr(form, "action"))
	if err != nil || !trusted(target) {
		return nil, nil, errors.New("the login form points outside the trusted HTTPS portal")
	}
	fields := make(url.Values)
	first(form, func(n *html.Node) bool {
		if n.Data == "input" && strings.EqualFold(attr(n, "type"), "hidden") {
			if name := attr(n, "name"); name != "" {
				fields.Add(name, attr(n, "value"))
			}
		}
		return false
	})
	return target, fields, nil
}

func fetchLogin(client *http.Client, start *url.URL) (*url.URL, url.Values, error) {
	u := start
	for range 5 {
		if !trusted(u) {
			return nil, nil, errors.New("the portal redirected outside its trusted HTTPS origin")
		}
		r, err := client.Get(u.String())
		if err != nil {
			var netErr *net.OpError
			if errors.As(err, &netErr) {
				return nil, nil, errors.New("cannot reach seraph.karunya.edu:1003 on KU-WL. Check DNS and Wi-Fi connectivity")
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return nil, nil, errors.New("Seraph timed out. Try kuwl status again")
			}
			return nil, nil, errors.New("could not establish verified HTTPS with Seraph. Check the system clock and portal certificate")
		}
		if redirect(r.StatusCode) {
			u, err = r.Location()
			r.Body.Close()
			if err != nil {
				return nil, nil, errors.New("invalid portal redirect")
			}
			continue
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			return nil, nil, fmt.Errorf("the portal returned HTTP %d", r.StatusCode)
		}
		return parseLogin(r.Body, u)
	}
	return nil, nil, errors.New("too many portal redirects")
}

type credentials struct {
	user, password string
	saved          bool
}

func prompt() (*credentials, error) {
	tty, err := openTerminal()
	if err != nil {
		return nil, errors.New("run from an interactive terminal to enter credentials")
	}
	defer tty.Close()
	fmt.Fprint(promptOutput(tty), "Seraph ID: ")
	name, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil || strings.TrimSpace(name) == "" {
		return nil, errors.New("no Seraph ID entered")
	}
	fmt.Fprint(promptOutput(tty), "Seraph password: ")
	password, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(promptOutput(tty))
	if err != nil || len(password) == 0 {
		return nil, errors.New("no Seraph password entered")
	}
	return &credentials{strings.TrimSpace(name), string(password), false}, nil
}

func signIn(client *http.Client, checkWiFi func() (bool, error), target *url.URL, fields url.Values, creds *credentials) (*url.URL, error) {
	if !trusted(target) {
		return nil, errors.New("refusing to send credentials outside the trusted HTTPS portal")
	}
	if ok, err := checkWiFi(); err != nil || !ok {
		return nil, errors.New("KU-WL disconnected before login")
	}
	fields.Set("username", creds.user)
	fields.Set("password", creds.password)
	r, err := client.PostForm(target.String(), fields)
	if err != nil {
		return nil, errors.New("could not submit the login over verified HTTPS")
	}
	defer r.Body.Close()
	if r.StatusCode < 200 || (r.StatusCode >= 300 && !redirect(r.StatusCode)) {
		return nil, fmt.Errorf("the portal rejected the request (HTTP %d)", r.StatusCode)
	}
	logout := responseLogoutURL(target, r)
	if !online(client) {
		return nil, errors.New("internet access could not be verified after login. Check your account in a browser")
	}
	return logout, nil
}

func step(client *http.Client, checkWiFi func() (bool, error), status, interactive bool, creds **credentials, session *watchSession) (message string, err error, stop bool) {
	if ok, err := checkWiFi(); err != nil {
		return "", fmt.Errorf("could not read Wi-Fi connection: %w", err), false
	} else if !ok {
		if session != nil {
			session.account, session.logout, session.dailyBackup = "", nil, false
		}
		return "", errors.New("not connected to KU-WL. Join it in your Wi-Fi settings"), false
	}
	isOnline := online(client)
	if isOnline && (status || session == nil) {
		return "Already online on KU-WL.", nil, false
	}

	var plan loginPlan
	if !status && (session != nil || *creds == nil) {
		c, err := loadConfig()
		if err != nil {
			return "", err, false
		}
		plan = currentLoginPlan(c)
	}

	if session.backupFailed(plan) && !isOnline {
		return "", errors.New("automatic backup sign-in failed today. Check the backup password and restart the watcher to retry"), false
	}

	if isOnline {
		if !session.needsSwitch(plan) {
			return "Already online on KU-WL.", nil, false
		}
		if session.logout == nil {
			return fmt.Sprintf("The %s account is selected. Waiting for the current Seraph session to end before switching.", plan.slot), nil, false
		}
		next, err := loginCredentials(plan.account)
		if err != nil {
			return "", err, false
		}
		logout := session.logout
		session.logout = nil // One logout attempt per verified session token.
		if err := endPortalSession(client, checkWiFi, logout); err != nil {
			return "", err, false
		}
		if online(client) {
			return "Seraph logout was requested. Waiting for the portal before switching accounts.", nil, false
		}
		*creds = next
	}
	if session != nil {
		session.account, session.logout, session.dailyBackup = "", nil, false
	}

	portal := discover(client)
	target, fields, err := fetchLogin(client, portal)
	if err != nil {
		return "", err, false
	}
	if status {
		return "Connected to KU-WL. Verified the Seraph login form.", nil, false
	}
	if *creds == nil && plan.account != "" {
		*creds, err = loginCredentials(plan.account)
		if err != nil {
			return "", err, !plan.dailyBackup
		}
	}
	if *creds == nil {
		if !interactive {
			return "", errors.New("no saved account. Run kuwl setup first"), true
		}
		*creds, err = prompt()
		if err != nil {
			return "", err, true
		}
		// Re-discover the challenge after interactive input in case it expired.
		portal = discover(client)
		target, fields, err = fetchLogin(client, portal)
		if err != nil {
			return "", err, false
		}
	}
	logout, err := signIn(client, checkWiFi, target, fields, *creds)
	if err != nil {
		if session != nil && plan.dailyBackup {
			session.failedBackupDay, session.failedBackupID = plan.day, plan.account
			return "", fmt.Errorf("automatic backup sign-in failed: %w", err), false
		}
		// Stop rather than repeatedly submitting invalid credentials.
		return "", err, true
	}
	if session != nil {
		session.account, session.logout, session.dailyBackup = (*creds).user, logout, plan.dailyBackup
	}
	if plan.dailyBackup {
		return "Signed in on KU-WL with the backup account for today.", nil, false
	}
	if plan.slot == "primary" {
		return "Signed in on KU-WL with the primary account.", nil, false
	}
	return "Signed in on KU-WL.", nil, false
}

func onKUWL() (bool, error) {
	device, err := kuwlInterface()
	return device != "", err
}

const (
	watchInterval    = 20 * time.Second
	retryMinInterval = time.Minute
	retryMaxInterval = 30 * time.Minute
)

// retryDelay keeps a background watcher alive after a failed sign-in. A bad
// password or an unreachable portal must not permanently disable login; the
// wait grows so invalid credentials are not submitted every few seconds.
func retryDelay(previous time.Duration, stop bool) time.Duration {
	if !stop {
		return watchInterval
	}
	if previous < retryMinInterval {
		return retryMinInterval
	}
	if previous < retryMaxInterval {
		return previous * 2
	}
	return retryMaxInterval
}

func configStamp() int64 {
	path, err := configPath()
	if err != nil {
		return 0
	}
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.ModTime().UnixNano()
}

func run() int {
	watch := flag.Bool("watch", false, "stay running and sign in again when needed")
	status := flag.Bool("status", false, "check Wi-Fi and captive portal without submitting credentials")
	nonInteractive := flag.Bool("non-interactive", false, "require saved credentials")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, `Usage: kuwl [setup | config [--path] | backup | switch primary|backup | login | status | watch | enable | disable | update | usage [YYYY-MM-DD]]
  setup     Save your primary Seraph account
  config    Open local account settings (--path prints the config file)
  backup    Open the backup account page
  switch    Select the account for the next login
  login     Sign in once (default)
  status    Check connectivity and portal without signing in
  watch     Monitor KU-WL until Ctrl+C
  enable    Start watching at desktop login
  disable   Stop and remove background login
  update    Install the latest verified release
  usage     Show KU-WL data measured on this device
Legacy --status and --watch flags are supported.`)
	}
	flag.Parse()
	if flag.NArg() > 0 && flag.NFlag() == 0 {
		switch strings.Join(flag.Args(), " ") {
		case "watch":
			*watch = true
		case "status":
			*status = true
		case "login":
		default:
			if err := manage(flag.Args()); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			return 0
		}
	}
	if (flag.NArg() != 0 && flag.NFlag() != 0) || (*watch && *status) {
		flag.Usage()
		return 2
	}
	var session *watchSession
	if *watch {
		go trackUsage()
		session = &watchSession{}
	}
	var creds *credentials
	var previous string
	delay := watchInterval
	lastConfig := configStamp()
	for {
		if stamp := configStamp(); stamp != lastConfig {
			lastConfig = stamp
			creds = nil
			delay = watchInterval
		}
		client := newClient()
		message, err, stop := step(client, onKUWL, *status, !*nonInteractive, &creds, session)
		client.CloseIdleConnections()
		if err != nil {
			message = err.Error()
			if message != previous {
				fmt.Fprintln(os.Stderr, message)
			}
			if !*watch {
				return 1
			}
		} else {
			if message != previous {
				fmt.Println(message)
			}
			if !*watch {
				return 0
			}
		}
		// Reload the selected account on the next challenge.
		if creds != nil && creds.saved {
			creds = nil
		}
		previous = message
		delay = retryDelay(delay, stop)
		time.Sleep(delay)
	}
}

func main() { os.Exit(run()) }
