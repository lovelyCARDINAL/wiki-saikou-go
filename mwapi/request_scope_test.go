package mwapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestRedirectPolicyKeepsSameOriginAndCallerPolicy(t *testing.T) {
	origin, _ := url.Parse("https://wiki.example")
	callCount := 0
	orig := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		callCount++
		return http.ErrUseLastResponse
	}}
	hc := scopedHTTPClient(orig, func(u *url.URL) bool { return sameOrigin(u, origin) })
	req, _ := http.NewRequest(http.MethodGet, "https://wiki.example/help", nil)
	if err := hc.CheckRedirect(req, nil); !errors.Is(err, http.ErrUseLastResponse) || callCount != 1 {
		t.Fatalf("same-origin caller policy: %v (%d calls)", err, callCount)
	}
	req, _ = http.NewRequest(http.MethodGet, "https://other.example/help", nil)
	if err := hc.CheckRedirect(req, nil); err == nil || callCount != 1 {
		t.Fatalf("out-of-scope destination: %v (%d calls)", err, callCount)
	}
}

func TestRESTScopeAcceptsOwnRoutesOnly(t *testing.T) {
	c, err := NewRESTClient(RESTConfig{BaseURL: "https://wiki.example/w/rest.php"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"https://wiki.example/w/rest.php/v1/page/A%2FB", true},
		{"https://wiki.example/w/api.php", false},
		{"https://other.example/w/rest.php/v1/page/Example", false},
	} {
		u, _ := url.Parse(tc.url)
		if got := c.inScope(u); got != tc.ok {
			t.Errorf("inScope(%s)=%v, want %v", tc.url, got, tc.ok)
		}
	}
}

func TestActionObservesSameOriginRedirectCookies(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.SetCookie(w, &http.Cookie{Name: "preference", Value: "1", Path: "/"})
			http.Redirect(w, r, "/finish", http.StatusFound)
			return
		}
		fmt.Fprint(w, `{"query":{"ok":true}}`)
	}))
	defer s.Close()
	observed := false
	c := New(s.URL+"/start", WithCookiesChange(func(jar http.CookieJar) {
		u, _ := url.Parse(s.URL)
		observed = len(jar.Cookies(u)) == 1
	}))
	if _, err := c.Get(context.Background(), nil); err != nil || !observed {
		t.Fatalf("request error=%v, observed redirect cookie=%v", err, observed)
	}
}

func TestSharedContextRespectsConfiguredTimeout(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	cancel()
	without, stop := sharedRequestContext(parent, 0)
	defer stop()
	if _, ok := without.Deadline(); ok || without.Err() != nil {
		t.Fatal("zero timeout should not inherit cancellation or introduce a deadline")
	}
	with, stop := sharedRequestContext(parent, time.Second)
	defer stop()
	if _, ok := with.Deadline(); !ok {
		t.Fatal("positive timeout needs a deadline")
	}
}

func TestCookieNotificationsSerializeWithSessionChanges(t *testing.T) {
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	oldJar, newJar := newManagedJar(), newManagedJar()
	var seen []http.CookieJar
	c := New("https://wiki.example", WithCookiesChange(func(jar http.CookieJar) {
		if jar == oldJar {
			close(entered)
			<-release
		}
		seen = append(seen, jar)
	}))
	go func() {
		c.notifyCookies(requestState{jar: oldJar})
		close(done)
	}()
	<-entered
	c.mu.Lock()
	c.resetSessionLocked(newJar)
	epoch := c.sessionEpoch
	c.mu.Unlock()
	c.notifyCookies(requestState{jar: newJar, session: epoch})
	close(release)
	<-done
	if len(seen) != 2 || seen[0] != oldJar || seen[1] != newJar {
		t.Fatalf("expected old notification to finish before the new one; got %d", len(seen))
	}
}

func TestActionPreservesHTTPAndAPIErrorTypes(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, `{"error":{"code":"maxlag","info":"busy"}}`)
	}))
	defer s.Close()
	c := New(s.URL, WithThrowOnApiError(true))
	_, err := c.Get(context.Background(), nil)
	var httpErr *HTTPError
	var apiErr *MediaWikiApiError
	if !errors.As(err, &httpErr) || !errors.As(err, &apiErr) || apiErr.Code != "maxlag" {
		t.Fatalf("both error types should be inspectable: %v", err)
	}
}

func TestBackoffCapsJitter(t *testing.T) {
	delay := CreateRetryDelay(BackoffOptions{BaseDelay: time.Second, MaxDelay: 2 * time.Second, Jitter: 1})
	if got := delay(nil, 10); got != 2*time.Second {
		t.Fatalf("jittered capped delay = %s", got)
	}
}
