package mwapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestCredentialLoginBootstrapCookies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = r.ParseForm()
		if r.Form.Get("meta") == "userinfo" {
			fmt.Fprint(w, `{"query":{"userinfo":{"id":0,"anon":true}}}`)
			return
		}
		if r.URL.Path == "/other/api.php" {
			if _, err := r.Cookie("gateway"); err == nil {
				t.Error("bootstrap cookie leaked to a different endpoint")
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		gateway, err := r.Cookie("gateway")
		if err != nil || gateway.Value != "configured" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if _, err := r.Cookie("session"); err == nil {
			t.Error("previous account cookie leaked into a credential attempt")
		}
		switch r.Form.Get("action") {
		case "query":
			fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"token"}}}`)
		case "login":
			if r.Form.Get("lgpassword") == "wrong" {
				fmt.Fprint(w, `{"login":{"result":"Failed"}}`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "Bob", Path: "/"})
			fmt.Fprint(w, `{"login":{"result":"Success","lgusername":"Bob"}}`)
		case "clientlogin":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "Carol", Path: "/"})
			fmt.Fprint(w, `{"clientlogin":{"status":"PASS","username":"Carol"}}`)
		default:
			t.Errorf("unexpected action %q", r.Form.Get("action"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	endpoint := srv.URL + "/w/api.php"
	u, _ := url.Parse(endpoint)
	for _, tc := range []struct {
		name  string
		login func(*Client) error
		want  string
	}{
		{"password and relogin", func(c *Client) error {
			if _, err := c.Login(ctx, "Bob", "pass"); err != nil {
				return err
			}
			// A failed account switch must not publish either the jar or identity.
			if _, err := c.Login(ctx, "Carol", "wrong"); err == nil || c.loggedInUser != "Bob" {
				t.Error("failed login did not preserve Bob's identity")
			}
			if cookieValue(c.CookieJar(), u, "session") != "Bob" {
				t.Error("failed login did not preserve Bob's cookie")
			}
			return c.Relogin(ctx)
		}, "Bob"},
		{"imported cookie fallback", func(c *Client) error {
			_, err := c.LoginWithOptions(ctx, LoginOptions{
				Username: "Bob", Password: "pass", CookieHeader: "session=expired",
			})
			return err
		}, "Bob"},
		{"clientlogin", func(c *Client) error {
			_, err := c.ClientLogin(ctx, "Carol", "pass", srv.URL, nil)
			return err
		}, "Carol"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jar, _ := cookiejar.New(nil)
			jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: "Alice", Path: "/"}, {Name: "gateway", Value: "old", Path: "/"}})
			seed := &http.Cookie{Name: "gateway", Value: "configured", Path: "/"}
			opt := WithLoginBootstrapCookies(seed)
			seed.Value = "mutated"
			c := New(endpoint, WithHTTPClient(&http.Client{Jar: jar}), opt)
			if err := tc.login(c); err != nil {
				t.Fatal(err)
			}
			if c.loggedInUser != tc.want || cookieValue(c.CookieJar(), u, "session") != tc.want {
				t.Fatalf("cookie and identity did not switch to %s", tc.want)
			}
			if err := c.SetBaseURL(srv.URL + "/other/api.php"); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Login(ctx, "Bob", "pass"); err == nil {
				t.Fatal("login to unseeded endpoint unexpectedly succeeded")
			}
		})
	}
}

func cookieValue(jar http.CookieJar, u *url.URL, name string) string {
	for _, cookie := range jar.Cookies(u) {
		if cookie.Name == name {
			return cookie.Value
		}
	}
	return ""
}
