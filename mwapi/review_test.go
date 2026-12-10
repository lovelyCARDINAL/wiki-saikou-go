package mwapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestFetchTokensWarmsCache(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 && r.URL.Query().Get("type") != "csrf|patrol" {
			t.Errorf("batch types = %q", r.URL.Query().Get("type"))
		}
		fmt.Fprint(w, `{"query":{"tokens":{"csrftoken":"cached","patroltoken":"patrol"}}}`)
	}))
	defer server.Close()
	c := New(server.URL + "/api.php")
	ctx := context.Background()
	if _, err := c.FetchTokens(ctx, TokenCSRF, TokenType("patrol")); err != nil {
		t.Fatal(err)
	}
	if token, err := c.GetToken(ctx, TokenCSRF); err != nil || token != "cached" || requests.Load() != 1 {
		t.Fatalf("token=%q requests=%d err=%v", token, requests.Load(), err)
	}
	if token, err := c.GetFreshToken(ctx, TokenCSRF); err != nil || token != "cached" || requests.Load() != 2 {
		t.Fatalf("refresh token=%q requests=%d err=%v", token, requests.Load(), err)
	}
}

func TestTokenWaiterCanCancelIndependently(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		fmt.Fprint(w, `{"query":{"tokens":{"csrftoken":"ok"}}}`)
	}))
	defer server.Close()
	c := New(server.URL + "/api.php")
	firstCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := make(chan error, 1)
	go func() { _, err := c.GetToken(firstCtx, TokenCSRF); first <- err }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("token request did not start")
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		close(release)
		t.Fatal(err)
	}
	close(release)
	token, err := c.GetToken(context.Background(), TokenCSRF)
	if err != nil || token != "ok" || calls.Load() != 1 {
		t.Fatalf("token=%q calls=%d err=%v", token, calls.Load(), err)
	}
}

func TestRetryBudgetIncludesSessionRecovery(t *testing.T) {
	var logins, queries atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch {
		case r.Form.Get("meta") == "tokens":
			fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"token"}}}`)
		case r.Form.Get("action") == "login":
			logins.Add(1)
			fmt.Fprint(w, `{"login":{"result":"Success","lgusername":"Alice"}}`)
		default:
			switch queries.Add(1) {
			case 2:
				fmt.Fprint(w, `{"errors":[{"code":"assertnameduserfailed"}]}`)
			default:
				w.WriteHeader(503)
				fmt.Fprint(w, `{}`)
			}
		}
	}))
	defer srv.Close()
	c := New(srv.URL+"/api.php", WithThrowOnApiError(true))
	ctx := context.Background()
	if _, err := c.Login(ctx, "Alice@bot", "test"); err != nil {
		t.Fatal(err)
	}
	p := RetryPolicy{Attempts: 2, ShouldRetry: func(err error, _ int) bool { return IsRetryableTransportError(err) }}
	if _, err := c.GetWithOptions(ctx, nil, &RequestOptions{Retry: &p}); err == nil || queries.Load() != 3 || logins.Load() != 2 {
		t.Fatalf("queries=%d logins=%d err=%v", queries.Load(), logins.Load(), err)
	}
}

func TestCookieOnlyAssertionKeepsEnvelopeWhenThrowingDisabled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"errors":[{"code":"assertnameduserfailed"}]}`)
	}))
	defer srv.Close()
	c := New(srv.URL + "/api.php")
	ctx := context.Background()
	if _, err := c.LoginWithOptions(ctx, LoginOptions{CookieHeader: "session=example", SkipVerification: true, AssertUser: "Alice"}); err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(ctx, nil)
	if err != nil || responseErrorCode(resp) != "assertnameduserfailed" {
		t.Fatalf("response=%+v err=%v", resp, err)
	}
}

func TestForcedTokenRefreshAfterSessionRecovery(t *testing.T) {
	var logins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch {
		case r.Form.Get("action") == "login":
			logins.Add(1)
			fmt.Fprint(w, `{"login":{"result":"Success","lgusername":"Alice"}}`)
		case r.Form.Get("type") == "login":
			fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"login"}}}`)
		case logins.Load() == 1:
			fmt.Fprint(w, `{"errors":[{"code":"assertnameduserfailed"}]}`)
		default:
			fmt.Fprint(w, `{"query":{"tokens":{"csrftoken":"fresh"}}}`)
		}
	}))
	defer srv.Close()
	c := New(srv.URL + "/api.php")
	ctx := context.Background()
	if _, err := c.Login(ctx, "Alice@bot", "fixture"); err != nil {
		t.Fatal(err)
	}
	got, err := c.GetFreshToken(ctx, TokenCSRF)
	if err != nil || got != "fresh" || logins.Load() != 2 {
		t.Fatalf("token=%q err=%v logins=%d", got, err, logins.Load())
	}
}

func TestClientTimeoutIsRetryable(t *testing.T) {
	if !IsRetryableTransportError(&url.Error{Op: "Get", Err: context.DeadlineExceeded}) {
		t.Fatal("HTTP client timeout was not recognized as a retryable transport failure")
	}
	if IsRetryableTransportError(context.Canceled) {
		t.Fatal("explicit cancellation was classified as retryable")
	}
}
