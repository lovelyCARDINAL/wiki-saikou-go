package mwapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestCookieCallbackCanReenterAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		switch r.Form.Get("action") {
		case "query":
			http.SetCookie(w, &http.Cookie{Name: "token-phase", Value: "1"})
			fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"login","csrftoken":"csrf"}}}`)
		case "login":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "Alice"})
			fmt.Fprint(w, `{"login":{"result":"Success","lgusername":"Alice"}}`)
		case "clientlogin":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "Alice"})
			fmt.Fprint(w, `{"clientlogin":{"status":"PASS","username":"Alice"}}`)
		case "logout":
			http.SetCookie(w, &http.Cookie{Name: "server-logout", Value: "1"})
			fmt.Fprint(w, `{"logout":""}`)
		default:
			t.Errorf("unexpected action %q", r.Form.Get("action"))
		}
	}))
	defer srv.Close()
	var callbacks atomic.Int32
	var c *Client
	c = New(srv.URL, WithCookiesChange(func(http.CookieJar) {
		callbacks.Add(1)
		// Same endpoint avoids a recursive new notification.
		if err := c.SetBaseURL(srv.URL); err != nil {
			t.Error(err)
		}
	}))
	for i, tc := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"login", func(ctx context.Context) error { _, err := c.Login(ctx, "Alice", "pass"); return err }},
		{"relogin", c.Relogin},
		{"clientlogin", func(ctx context.Context) error {
			_, err := c.ClientLogin(ctx, "Alice", "pass", srv.URL, nil)
			return err
		}},
		{"logout", c.Logout},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		done := make(chan error, 1)
		go func() { done <- tc.run(ctx) }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
		case <-ctx.Done():
			t.Fatalf("%s blocked in cookie callback", tc.name)
		}
		cancel()
		if got := callbacks.Load(); got != int32(i+1) {
			t.Fatalf("%s: got %d notifications, want %d", tc.name, got, i+1)
		}
	}
}

func TestQueuedAuthObservesContext(t *testing.T) {
	inLogin := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		if r.Form.Get("action") == "login" {
			close(inLogin)
			<-release
			fmt.Fprint(w, `{"login":{"result":"Success","lgusername":"Alice"}}`)
			return
		}
		fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"login"}}}`)
	}))
	defer srv.Close()
	defer close(release)
	c := New(srv.URL)
	go func() { _, _ = c.Login(context.Background(), "Alice", "pass") }()
	select {
	case <-inLogin:
	case <-time.After(2 * time.Second):
		t.Fatal("first login did not start")
	}
	for _, tc := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"login", func(ctx context.Context) error { _, err := c.Login(ctx, "Bob", "pass"); return err }},
		{"clientlogin", func(ctx context.Context) error { _, err := c.ClientLogin(ctx, "Bob", "pass", srv.URL, nil); return err }},
		{"logout", c.Logout},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		done := make(chan error, 1)
		go func() { done <- tc.run(ctx) }()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s: expected deadline, got %v", tc.name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s did not return while the first login held the gate", tc.name)
		}
		cancel()
	}
}
