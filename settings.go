package main

import (
	"crypto/rand"
	_ "embed"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"sync"
	"time"
)

//go:embed settings.html
var pageHTML string
var page = template.Must(template.New("settings").Parse(pageHTML))

func settingsHandler(host, path string) http.Handler {
	var mu sync.Mutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		if r.Host != host || r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		slot := "primary"
		if r.URL.Query().Get("slot") == "backup" {
			slot = "backup"
		}
		var message string
		var reveal bool
		switch r.Method {
		case "POST":
			if r.Header.Get("Origin") != "http://"+host {
				http.Error(w, "Invalid origin", 403)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 8192)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Invalid form", 400)
				return
			}
			action := r.PostForm.Get("action")
			if action == "reveal" {
				reveal = true
			} else if err := update(action, slot, r.PostForm.Get("id"), r.PostForm.Get("password")); err != nil {
				message = err.Error()
			} else {
				http.Redirect(w, r, path+"?slot="+slot+"&saved=1", http.StatusSeeOther)
				return
			}
		case "GET":
		default:
			http.Error(w, "Unsupported method", 405)
			return
		}
		c, err := loadConfig()
		if err != nil {
			http.Error(w, "Cannot read settings. Check kuwl config --path.", 500)
			return
		}
		var password string
		if reveal {
			password, err = savedPassword(c.account(slot))
			if err != nil {
				message = err.Error()
			}
		}
		plan := currentLoginPlan(c)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page.Execute(w, struct {
			config
			Slot, ID, Message, Password, CredentialStore string
			NextAccount                                  string
			DailyBackup                                  bool
			Saved                                        bool
		}{c, slot, c.account(slot), message, password, credentialStore, plan.slot, plan.dailyBackup, r.URL.Query().Get("saved") == "1"})
	})
}

func settingsPage(backup bool) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	host := listener.Addr().String()
	path := "/" + rand.Text() + "/"
	address := "http://" + host + path
	if backup {
		address += "?slot=backup"
	}
	server := http.Server{Handler: settingsHandler(host, path), ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
	timer := time.AfterFunc(10*time.Minute, func() { server.Close() })
	defer timer.Stop()
	fmt.Println("Open this private link on this computer:", address)
	fmt.Println("Settings close in 10 minutes. Press Ctrl+C to close sooner.")
	go openBrowser(address)
	if err := server.Serve(listener); err != http.ErrServerClosed {
		return err
	}
	return nil
}
