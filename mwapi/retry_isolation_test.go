package mwapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTokenAndOrdinaryRetryBudgetsAreIndependent(t *testing.T) {
	type variation struct {
		name                  string
		option                Option
		per                   *PostWithTokenOptions
		wantReads, wantWrites int32
	}
	policy := RetryPolicy{Attempts: 1, ShouldRetry: func(error, int) bool { return true }}
	for _, tc := range []variation{
		{"default", nil, nil, 2, 2},
		{"client ordinary cap", WithRetryPolicy(policy), nil, 2, 2},
		{"request ordinary cap", nil, &PostWithTokenOptions{Policy: &policy}, 2, 2},
		{"explicit token cap", nil, &PostWithTokenOptions{Retry: 1}, 1, 1},
		{"client token cap", WithTokenRetry(1), nil, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads, writes atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				if r.Form.Get("action") == "query" {
					fmt.Fprintf(w, `{"query":{"tokens":{"csrftoken":"token-%d"}}}`, reads.Add(1))
				} else if writes.Add(1) == 1 {
					fmt.Fprint(w, `{"error":{"code":"badtoken","info":"stale"}}`)
				} else {
					if r.Form.Get("token") != "token-2" {
						t.Error("retry did not use refreshed token")
					}
					fmt.Fprint(w, `{"mock":{"result":"Success"}}`)
				}
			}))
			defer s.Close()
			c := New(s.URL, tc.option)
			_, err := c.PostWithToken(context.Background(), TokenCSRF, map[string]any{"action": "mock"}, tc.per)
			if (err != nil) != (tc.wantWrites == 1) || reads.Load() != tc.wantReads || writes.Load() != tc.wantWrites {
				t.Fatalf("got %d reads, %d posts, err=%v", reads.Load(), writes.Load(), err)
			}
		})
	}
}

func TestTokenRecoveryDoesNotSpendNetworkRetry(t *testing.T) {
	var queries, calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("action") == "query" {
			fmt.Fprintf(w, `{"query":{"tokens":{"csrftoken":"token-%d"}}}`, queries.Add(1))
			return
		}
		switch calls.Add(1) {
		case 1:
			fmt.Fprint(w, `{"error":{"code":"badtoken","info":"stale"}}`)
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{}`)
		default:
			fmt.Fprint(w, `{}`)
		}
	}))
	defer s.Close()
	newClient := func(attempts int) *Client {
		return New(s.URL, WithRetryPolicy(RetryPolicy{Attempts: attempts, ShouldRetry: func(_ error, n int) bool {
			if n != 0 {
				t.Errorf("expected own ordinary-retry index 0, got %d", n)
			}
			return true
		}}))
	}
	c := newClient(2)
	if _, err := c.PostWithToken(context.Background(), TokenCSRF, map[string]any{"action": "mock"}, nil); err != nil || calls.Load() != 3 || queries.Load() != 2 {
		t.Fatalf("expected separate token recovery and ordinary retry, got %d posts, %d token reads, %v", calls.Load(), queries.Load(), err)
	}
	calls.Store(0)
	queries.Store(0)
	c = newClient(1)
	if _, err := c.PostWithToken(context.Background(), TokenCSRF, map[string]any{"action": "mock"}, nil); err == nil || calls.Load() != 2 || queries.Load() != 2 {
		t.Fatalf("ordinary limit should still stop 503: got %d posts, %d token reads, %v", calls.Load(), queries.Load(), err)
	}
}

func TestCredentialLoginDoesNotSpendNetworkRetryOnBadToken(t *testing.T) {
	var reads, logins atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("action") == "query" {
			fmt.Fprintf(w, `{"query":{"tokens":{"logintoken":"token-%d"}}}`, reads.Add(1))
		} else if logins.Add(1) == 1 {
			fmt.Fprint(w, `{"login":{"result":"NeedToken"}}`)
		} else {
			if r.Form.Get("lgtoken") != "token-2" {
				t.Error("login did not refresh token")
			}
			fmt.Fprint(w, `{"login":{"result":"Success","lgusername":"Alice"}}`)
		}
	}))
	defer s.Close()
	c := New(s.URL, WithRetryPolicy(RetryPolicy{Attempts: 1}))
	if _, err := c.Login(context.Background(), "Alice", "local-test"); err != nil || reads.Load() != 2 || logins.Load() != 2 {
		t.Fatalf("expected successful token recovery, got %d token reads, %d logins, %v", reads.Load(), logins.Load(), err)
	}
}

func TestClientLoginRespectsKeepLogin(t *testing.T) {
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("%v", keep), func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				switch {
				case r.Form.Get("meta") == "tokens":
					fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"token"}}}`)
				case r.Form.Get("action") == "clientlogin":
					fmt.Fprint(w, `{"clientlogin":{"status":"PASS","username":"Alice"}}`)
				default:
					want := ""
					if keep {
						want = "Alice"
					}
					if got := r.Form.Get("assertuser"); got != want {
						t.Errorf("assertuser=%q, want %q", got, want)
					}
					fmt.Fprint(w, `{"query":{}}`)
				}
			}))
			defer s.Close()
			c := New(s.URL, WithKeepLogin(keep))
			if _, err := c.ClientLogin(context.Background(), "Alice", "local-test", s.URL, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Get(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestActionOriginGuardAfterHook(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/rewritten" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		fmt.Fprint(w, `{}`)
	}))
	defer s.Close()
	c := New(s.URL)
	_, err := c.GetWithOptions(context.Background(), nil, &RequestOptions{Hooks: Hooks{BeforeRequest: func(r *http.Request) error {
		r.URL, _ = url.Parse("https://other.invalid/api.php")
		return nil
	}}})
	if err == nil || !strings.Contains(err.Error(), "request origin") || requests.Load() != 0 {
		t.Fatalf("expected origin change rejected before sending, got %v", err)
	}
	_, err = c.GetWithOptions(context.Background(), nil, &RequestOptions{Hooks: Hooks{BeforeRequest: func(r *http.Request) error {
		r.URL.Path = "/rewritten"
		return nil
	}}})
	if err != nil || requests.Load() != 1 {
		t.Fatalf("same-origin hook change should work: %v", err)
	}
}
