package mwapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNodeCookieTemporaryErrorDoesNotReplaceSession(t *testing.T) {
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if r.URL.Query().Get("meta") != "userinfo" {
			t.Errorf("unexpected credential fallback: %s", r.Method)
		}
		fmt.Fprint(w, `{"errors":[{"code":"maxlag","text":"lagged"}]}`)
	}))
	defer s.Close()
	for _, throw := range []bool{false, true} {
		c := New(s.URL+"/mw", WithThrowOnApiError(throw))
		if _, err := c.LoginWithOptions(context.Background(), LoginOptions{CookieHeader: "session=previous", SkipVerification: true, AssertUser: "Alice"}); err != nil {
			t.Fatal(err)
		}
		previous := c.CookieJar()
		_, err := c.LoginWithOptions(context.Background(), LoginOptions{Username: "u", Password: "p", CookieHeader: "session=fixture", Retry: &RetryPolicy{Attempts: 2, ShouldRetry: func(e error, _ int) bool {
			api, ok := IsMediaWikiApiError(e)
			return ok && api.Code == "maxlag"
		}}})
		if api, ok := IsMediaWikiApiError(err); !ok || api.Code != "maxlag" {
			t.Fatalf("error = %v", err)
		}
		cookies, _ := c.ExportCookies()
		if c.CookieJar() != previous || !strings.Contains(string(cookies), "previous") || strings.Contains(string(cookies), "fixture") {
			t.Fatalf("failed verification changed the active jar: %s", cookies)
		}
	}
	if got := n.Load(); got != 4 {
		t.Fatalf("verification attempts = %d", got)
	}
}

func TestNodeLogoutClearsOnServerError(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("assert") != "" || r.Form.Get("assertuser") != "" {
			t.Error("logout must not inject an assertion")
		}
		if r.Form.Get("meta") == "tokens" {
			fmt.Fprint(w, `{"query":{"tokens":{"csrftoken":"fixture"}}}`)
			return
		}
		fmt.Fprint(w, `{"error":{"code":"readonly","text":"read only"}}`)
	}))
	defer s.Close()
	c := New(s.URL + "/api.php")
	ctx := context.Background()
	if _, err := c.LoginWithOptions(ctx, LoginOptions{CookieHeader: "session=fixture", SkipVerification: true, AssertUser: "Fixture"}); err != nil {
		t.Fatal(err)
	}
	err := c.Logout(ctx)
	if api, ok := IsMediaWikiApiError(err); !ok || api.Code != "readonly" {
		t.Fatalf("error = %v", err)
	}
	data, _ := c.ExportCookies()
	if string(data) != "[]" || c.assertLoggedIn || len(c.tokens) != 0 {
		t.Fatalf("local session not cleared: %s", data)
	}
}

func TestNodeConcurrentReloginAndWaiterCancellation(t *testing.T) {
	var logins, failed atomic.Int32
	both := make(chan struct{})
	reloginStarted := make(chan struct{})
	unblock := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch {
		case r.Form.Get("meta") == "tokens":
			fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"fixture"}}}`)
		case r.Form.Get("action") == "login":
			if n := logins.Add(1); n == 2 {
				close(reloginStarted)
				<-unblock
			}
			fmt.Fprint(w, `{"login":{"result":"Success","lgusername":"WikiUser"}}`)
		case logins.Load() == 1:
			if failed.Add(1) == 2 {
				close(both)
			}
			<-both
			fmt.Fprint(w, `{"errors":[{"code":"other"},{"code":"assertnameduserfailed"}]}`)
		default:
			fmt.Fprint(w, `{"query":{"ok":true}}`)
		}
	}))
	defer func() {
		select {
		case <-unblock:
		default:
			close(unblock)
		}
		s.Close()
	}()
	c := New(s.URL + "/api.php")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if _, err := c.Login(ctx, "u", "p"); err != nil {
		t.Fatal(err)
	}
	first, stop := context.WithCancel(ctx)
	defer stop()
	a, b := make(chan error, 1), make(chan error, 1)
	go func() { _, err := c.Get(first, nil); a <- err }()
	go func() { _, err := c.Get(ctx, nil); b <- err }()
	select {
	case <-reloginStarted:
	case <-ctx.Done():
		t.Fatal("relogin did not start")
	}
	stop()
	select {
	case err := <-a:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled waiter = %v", err)
		}
	case <-ctx.Done():
		t.Fatal("waiter hung")
	}
	close(unblock)
	if err := <-b; err != nil {
		t.Fatal(err)
	}
	if n := logins.Load(); n != 2 {
		t.Fatalf("login count = %d", n)
	}
}

func TestNodeLoginOptionsAndReason(t *testing.T) {
	var tokenCalls, loginCalls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("meta") == "tokens" {
			tokenCalls.Add(1)
			fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"fixture"}}}`)
			return
		}
		if r.Form.Get("lgdomain") != "Example" {
			t.Error("login parameters not forwarded")
		}
		if loginCalls.Add(1) == 1 {
			w.WriteHeader(503)
			fmt.Fprint(w, `{"error":{"code":"maxlag"}}`)
			return
		}
		fmt.Fprint(w, `{"login":{"result":"Failed","reason":{"code":"wrongpassword","text":"Incorrect password"}}}`)
	}))
	defer s.Close()
	c := New(s.URL + "/api.php")
	no := false
	r, err := c.LoginWithOptions(context.Background(), LoginOptions{Username: "u", Password: "p", Params: map[string]any{"lgdomain": "Example"}, Retry: &RetryPolicy{Attempts: 2, ShouldRetry: isHTTPRetryForTest}, NoCache: &no})
	if err == nil || r == nil || r.Reason != "Incorrect password" || r.ReasonCode != "wrongpassword" {
		t.Fatalf("result = %#v, err = %v", r, err)
	}
	if tokenCalls.Load() != 1 || loginCalls.Load() != 2 {
		t.Fatalf("token calls = %d, login calls = %d", tokenCalls.Load(), loginCalls.Load())
	}
}

func isHTTPRetryForTest(e error, _ int) bool { return IsRetryableTransportError(e) }

func TestNodeEndpointChangePinsInflightSession(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		http.SetCookie(w, &http.Cookie{Name: "old", Value: "fixture"})
		fmt.Fprint(w, `{"query":{"tokens":{"csrftoken":"old"}}}`)
	}))
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		old.Close()
	}()
	next := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("old site's credentials were sent")
		}
		fmt.Fprint(w, `{"query":{"tokens":{"csrftoken":"new"}}}`)
	}))
	defer next.Close()
	c := New(old.URL+"/mw", WithHeaders(http.Header{"authorization": {"fixture"}}))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := c.GetToken(ctx, TokenCSRF); done <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("token request did not start")
	}
	if err := c.SetBaseURL(next.URL + "/api/v1"); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; !errors.Is(err, ErrSessionChanged) {
		t.Fatalf("old request = %v", err)
	}
	if v, err := c.GetToken(ctx, TokenCSRF); err != nil || v != "new" {
		t.Fatalf("new token = %q, %v", v, err)
	}
}

func TestNodeActionMultipartAndRESTDecode(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mw":
			if err := r.ParseMultipartForm(1 << 16); err != nil {
				t.Errorf("multipart: %v", err)
			}
			if r.URL.Query().Get("origin") != "https://example.org" || r.Form.Get("token") != "fixture" ||
				strings.Join(r.PostForm["value"], ",") != "A,B" {
				t.Errorf("URL/form mismatch: %s %+v", r.URL, r.PostForm)
			}
			fmt.Fprint(w, `{}`)
		case "/rest/json":
			w.Header().Set("Content-Type", "application/problem+json")
			fmt.Fprint(w, `{"id":9007199254740993}`)
		case "/rest/text":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			fmt.Fprint(w, "text")
		default:
			fmt.Fprint(w, "0123456789")
		}
	}))
	defer s.Close()
	ctx := context.Background()
	c := New(s.URL+"/mw", WithNodeFormEncoding(), WithTimeout(0), WithMaxResponseBytes(0))
	c.tokens[TokenCSRF] = "fixture"
	_, err := c.PostWithToken(ctx, TokenCSRF, url.Values{"value": {"A", "B"}, "origin": {"https://example.org"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rest, err := NewRESTClient(RESTConfig{BaseURL: s.URL + "/rest", ResponseType: RESTAuto})
	if err != nil {
		t.Fatal(err)
	}
	got, err := rest.Get(ctx, "json", nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := got.Data.(map[string]any)["id"]; v != json.Number("9007199254740993") {
		t.Fatalf("id = %v", v)
	}
	got, err = rest.Get(ctx, "text", nil)
	if err != nil || got.Data != "text" {
		t.Fatalf("text = %#v, %v", got, err)
	}
	n := int64(5)
	limited, _ := NewRESTClient(RESTConfig{BaseURL: s.URL + "/rest", MaxResponseBytes: &n})
	if _, err := limited.Get(ctx, "long", nil); err == nil {
		t.Fatal("response limit not applied")
	}
}

func TestAccountSwitchPublishesCookieAndAssertionTogether(t *testing.T) {
	for _, outcome := range []string{"success", "failed", "wrong user"} {
		t.Run(outcome, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			probe := make(chan [2]string, 2)
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.ParseForm()
				switch {
				case r.Form.Get("meta") == "tokens":
					if _, err := r.Cookie("live"); err == nil {
						t.Error("candidate received the active cookie")
					}
					http.SetCookie(w, &http.Cookie{Name: "candidate", Value: "temp", Path: "/"})
					fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"fixture"}}}`)
				case r.Form.Get("action") == "login":
					if _, err := r.Cookie("candidate"); err != nil {
						t.Error("candidate cookie not retained between login requests")
					}
					close(started)
					<-release
					http.SetCookie(w, &http.Cookie{Name: "live", Value: "bob", Path: "/"})
					switch outcome {
					case "success":
						fmt.Fprint(w, `{"login":{"result":"Success","lgusername":"Bob"}}`)
					case "wrong user":
						fmt.Fprint(w, `{"login":{"result":"Success","lgusername":"Unexpected"}}`)
					default:
						fmt.Fprint(w, `{"login":{"result":"Failed","reason":"wrong password"}}`)
					}
				default:
					if _, err := r.Cookie("candidate"); err == nil && r.Form.Get("assertuser") != "Bob" {
						t.Error("unconfirmed candidate cookie escaped")
					}
					cookie, _ := r.Cookie("live")
					value := ""
					if cookie != nil {
						value = cookie.Value
					}
					probe <- [2]string{value, r.Form.Get("assertuser")}
					fmt.Fprint(w, `{}`)
				}
			}))
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
				s.Close()
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			var changes atomic.Int32
			c := New(s.URL+"/api.php", WithCookiesChange(func(http.CookieJar) { changes.Add(1) }))
			if _, err := c.LoginWithOptions(ctx, LoginOptions{CookieHeader: "live=alice", SkipVerification: true, AssertUser: "Alice"}); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := c.LoginWithOptions(ctx, LoginOptions{Username: "Bob", Password: "fixture", AssertUser: "Bob"})
				done <- err
			}()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("candidate login did not start")
			}
			check := func(want [2]string) {
				t.Helper()
				if _, err := c.Get(ctx, nil); err != nil {
					t.Fatal(err)
				}
				select {
				case got := <-probe:
					if got != want {
						t.Fatalf("cookie/assertion = %q, want %q", got, want)
					}
				case <-ctx.Done():
					t.Fatal("no probe")
				}
			}
			check([2]string{"alice", "Alice"})
			if changes.Load() != 1 {
				t.Fatal("candidate cookie published before validation")
			}
			close(release)
			err := <-done
			if outcome == "success" {
				if err != nil {
					t.Fatal(err)
				}
				check([2]string{"bob", "Bob"})
				if changes.Load() != 2 {
					t.Fatalf("callback count = %d", changes.Load())
				}
			} else {
				if err == nil {
					t.Fatal("unconfirmed login accepted")
				}
				check([2]string{"alice", "Alice"})
				if changes.Load() != 1 {
					t.Fatalf("callback count = %d", changes.Load())
				}
			}
		})
	}
}
