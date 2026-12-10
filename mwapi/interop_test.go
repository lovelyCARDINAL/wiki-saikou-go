package mwapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestFexiosCookieRoundTrip(t *testing.T) {
	endpoint, _ := url.Parse("https://wiki.example.org/w/api.php")
	until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	// The property names and date representations match fexios CookieJar.toJSON().
	fixture := fmt.Sprintf(`[
  {"name":"host","value":"x","domain":"wiki.example.org","path":"/w","secure":true,"httpOnly":true,"sameSite":"Lax","_hostOnly":true,"expires":%q},
  {"name":"shared","value":"y","domain":"example.org","path":"/","_hostOnly":false,"maxAge":3600,"_createdAt":%q},
  {"name":"foreign","value":"z","domain":"login.example.net","path":"/","_hostOnly":true},
  {"name":"old","value":"ignore","domain":"example.org","path":"/","expires":%q}
 ]`, until, time.Now().UTC().Format(time.RFC3339Nano), past)
	jar, yes, err := stageCookies(endpoint, []byte(fixture), nil, "")
	if err != nil || !yes {
		t.Fatalf("provided=%v err=%v", yes, err)
	}
	for _, tc := range []struct{ target, want string }{
		{"https://wiki.example.org/w/api.php", "host=x; shared=y"},
		{"https://wiki.example.org/other", "shared=y"},
		{"http://wiki.example.org/w/api.php", "shared=y"},
		{"https://sibling.example.org/w/api.php", "shared=y"},
		{"https://login.example.net/", "foreign=z"},
		{"https://other.example.net/", ""},
	} {
		target, _ := url.Parse(tc.target)
		req := &http.Request{Header: make(http.Header)}
		for _, cookie := range jar.Cookies(target) {
			req.AddCookie(cookie)
		}
		if got := req.Header.Get("Cookie"); got != tc.want {
			t.Errorf("%s cookies %q, want %q", tc.target, got, tc.want)
		}
	}
	data, err := json.Marshal(jar.snapshot())
	if err != nil {
		t.Fatal(err)
	}
	again, _, err := stageCookies(endpoint, data, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	second, _ := json.Marshal(again.snapshot())
	if string(second) != string(data) {
		t.Fatal("cookie metadata changed after Go round trip")
	}
	if len(jar.snapshot()) != 3 {
		t.Fatal("expired cookie persisted")
	}
}

func TestExpiredMaxAgeAndPublicSuffix(t *testing.T) {
	u, _ := url.Parse("https://wiki.example.co.uk/w/api.php")
	jar := newManagedJar()
	jar.SetCookies(u, []*http.Cookie{{Name: "super", Value: "x", Domain: "co.uk"}, {Name: "normal", Value: "y", Path: "/w", MaxAge: 10}})
	records := jar.snapshot()
	if len(records) != 1 || records[0].Name != "normal" {
		t.Fatalf("records=%v", records)
	}
	jar.SetCookies(u, []*http.Cookie{{Name: "normal", Value: "", Path: "/w", MaxAge: -1}})
	if len(jar.snapshot()) != 0 {
		t.Fatal("deleted cookie still exported")
	}
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	loaded, _, err := stageCookies(u, []byte(fmt.Sprintf(`[{"name":"dead","value":"x","maxAge":2,"_createdAt":%q}]`, past)), nil, "")
	if err != nil || len(loaded.snapshot()) != 0 {
		t.Fatalf("expired maxAge loaded, err=%v", err)
	}
}

func TestInvalidCookieImportLeavesActiveSession(t *testing.T) {
	c := New("https://wiki.example.org/w/api.php")
	ctx := context.Background()
	if _, err := c.LoginWithOptions(ctx, LoginOptions{CookieHeader: "keep=y", SkipVerification: true}); err != nil {
		t.Fatal(err)
	}
	old := c.CookieJar()
	if _, err := c.LoginWithOptions(ctx, LoginOptions{CookiesJSON: []byte(" ")}); err == nil {
		t.Fatal("invalid import accepted")
	}
	if c.CookieJar() != old || len(c.CookieJar().Cookies(c.endpoint)) != 1 {
		t.Fatal("invalid import mutated the active jar")
	}
	// Older Go JSON still works.
	if _, err := c.LoginWithOptions(ctx, LoginOptions{CookiesJSON: []byte(`[{"Name":"legacy","Value":"v"}]`), SkipVerification: true}); err != nil {
		t.Fatal(err)
	}
	if cookie := c.CookieJar().Cookies(c.endpoint); len(cookie) != 1 || cookie[0].Name != "legacy" {
		t.Fatalf("cookies=%v", cookie)
	}
}

func TestActionHooksRunPerAttempt(t *testing.T) {
	order := []string{}
	global := Hooks{
		BeforeRequest: func(r *http.Request) error {
			order = append(order, "global request")
			r.Header.Set("X-Got-Hooks", "global")
			return nil
		},
		AfterRawResponse: func(r *http.Response) error { order = append(order, "global raw"); return nil },
		AfterResponse:    func(r *Response) error { order = append(order, "global response"); return nil },
	}
	local := Hooks{
		BeforeRequest: func(r *http.Request) error {
			order = append(order, "local request")
			r.Header.Set("X-Got-Hooks", r.Header.Get("X-Got-Hooks")+",local")
			return nil
		},
		AfterRawResponse: func(r *http.Response) error { order = append(order, "local raw"); return nil },
		AfterResponse: func(r *Response) error {
			order = append(order, "local response")
			r.Header.Set("X-Observed", "yes")
			return nil
		},
	}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Got-Hooks") != "global,local" {
			t.Error("hook header not set")
		}
		calls++
		if calls == 1 {
			w.WriteHeader(503)
		}
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	policy := RetryPolicy{Attempts: 2, ShouldRetry: func(err error, _ int) bool { return IsRetryableTransportError(err) }}
	c := New(srv.URL+"/api.php", WithHooks(global))
	resp, err := c.GetWithOptions(context.Background(), nil, &RequestOptions{Hooks: local, Retry: &policy})
	sequence := []string{"global request", "local request", "global raw", "local raw", "global response", "local response"}
	want := append(append([]string{}, sequence...), sequence...)
	if err != nil || resp.Header.Get("X-Observed") != "yes" || strings.Join(order, "|") != strings.Join(want, "|") {
		t.Fatalf("err=%v order=%v", err, order)
	}
}

func TestRESTHooksCanReplaceResponseOrAbort(t *testing.T) {
	abort := errors.New("not sent")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest.php/real" {
			t.Error("aborted request reached the server")
		}
		fmt.Fprint(w, "original")
	}))
	defer srv.Close()
	c, err := NewRESTClient(RESTConfig{BaseURL: srv.URL + "/rest.php", Hooks: Hooks{
		AfterRawResponse: func(r *http.Response) error {
			r.Body.Close()
			r.Body = io.NopCloser(strings.NewReader("changed"))
			return nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(context.Background(), "real", nil)
	if err != nil || resp.Text() != "changed" {
		t.Fatalf("result=%v err=%v", resp, err)
	}
	_, err = c.Get(context.Background(), "aborted", &RESTRequestOptions{Hooks: Hooks{BeforeRequest: func(*http.Request) error { return abort }}})
	if !errors.Is(err, abort) {
		t.Fatalf("err=%v", err)
	}
}
