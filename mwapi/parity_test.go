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
	"sync/atomic"
	"testing"
	"time"
)

func TestActionRetryHTTPAndMaxlag(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "0")
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(503)
			fmt.Fprint(w, "<html>busy</html>")
		case 2:
			w.WriteHeader(429)
			fmt.Fprint(w, `{"error":{"code":"ratelimited"}}`)
		case 3:
			fmt.Fprint(w, `{"error":{"code":"maxlag","text":"lagged"}}`)
		default:
			fmt.Fprint(w, `{"continue":{"continue":"-||","cmcontinue":"abc"},"query":{}}`)
		}
	}))
	defer srv.Close()
	var seen []int
	policy := RetryPolicy{Attempts: 4, Delay: CreateRetryDelay(BackoffOptions{}), OnRetry: func(_ error, i int) { seen = append(seen, i) }, ShouldRetry: func(err error, _ int) bool {
		e, ok := IsMediaWikiApiError(err)
		return IsRetryableTransportError(err) || ok && e.Code == "maxlag"
	}}
	c := New(srv.URL+"/api.php", WithThrowOnApiError(true))
	response, err := c.GetWithOptions(context.Background(), nil, &RequestOptions{Retry: &policy})
	if err != nil || response.Continue["cmcontinue"] != "abc" || fmt.Sprint(seen) != "[0 1 2]" {
		t.Fatalf("response=%+v err=%v retries=%v", response, err, seen)
	}
}

func TestWriteDoesNotRetryByDefault(t *testing.T) {
	var writes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("meta") == "tokens" {
			fmt.Fprint(w, `{"query":{"tokens":{"csrftoken":"fresh"}}}`)
			return
		}
		writes.Add(1)
		w.WriteHeader(503)
		fmt.Fprint(w, "busy")
	}))
	defer srv.Close()
	c := New(srv.URL + "/api.php")
	_, err := c.PostWithToken(context.Background(), TokenCSRF, map[string]any{"action": "edit"}, nil)
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != 503 || writes.Load() != 1 {
		t.Fatalf("err=%v writes=%d", err, writes.Load())
	}
}

func TestRetriesCancelDuringBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := RetryPolicy{Attempts: 3, ShouldRetry: func(error, int) bool { return true }, OnRetry: func(error, int) { cancel() }, Delay: func(error, int) time.Duration { return time.Minute }}
	count := 0
	_, err := executeRetry(ctx, p, func() (*Response, error) { count++; return nil, io.ErrUnexpectedEOF })
	if !errors.Is(err, context.Canceled) || count != 1 {
		t.Fatalf("err=%v count=%d", err, count)
	}
}

func TestRetryAfterDateAndFallback(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	h := http.Header{"Retry-After": {now.Add(3 * time.Second).UTC().Format(http.TimeFormat)}}
	e := &HTTPError{Header: h}
	if got, ok := ParseRetryAfter(e, now, 2*time.Second); !ok || got != 2*time.Second {
		t.Fatalf("delay=%v parsed=%v", got, ok)
	}
	h.Set("Retry-After", "invalid")
	if got := CreateRetryDelay(BackoffOptions{})(e, 2); got != 400*time.Millisecond {
		t.Fatalf("delay=%v", got)
	}
}

func TestRESTPathBodyAndText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PUT" || r.URL.EscapedPath() != "/w/rest.php/v1/page/A%2FB%20%23%E4%B8%AD" || r.URL.Query().Get("x") != "y" {
			t.Errorf("request %s %s", r.Method, r.URL)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["source"] != "text" {
			t.Errorf("body=%v err=%v", body, err)
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "done")
	}))
	defer srv.Close()
	c, err := NewRESTClient(RESTConfig{BaseURL: srv.URL + "/w/rest.php?ignored=yes#ignored"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Get(context.Background(), "v1/{id}", nil); err == nil {
		t.Fatal("missing path variable accepted")
	}
	response, err := c.Put(context.Background(), "/v1/page/{title}", map[string]string{"source": "text"}, &RESTRequestOptions{PathParams: map[string]string{"title": "A/B #中"}, Query: url.Values{"x": {"y"}}})
	if err != nil || response.Text() != "done" {
		t.Fatalf("response=%+v err=%v", response, err)
	}
}

func TestCookieLoginAndNamedAssertion(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cookie, err := r.Cookie("session"); err != nil || cookie.Value != "ok" {
			t.Errorf("cookie %v %v", cookie, err)
		}
		if calls.Add(1) == 1 {
			if r.URL.Query().Get("meta") != "userinfo" || r.URL.Query().Get("assertuser") != "" {
				t.Errorf("verification %s", r.URL)
			}
			fmt.Fprint(w, `{"query":{"userinfo":{"id":7,"name":"Alice"}}}`)
			return
		}
		if r.URL.Query().Get("assertuser") != "Alice" {
			t.Errorf("request missing assertuser: %s", r.URL)
		}
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	c := New(srv.URL + "/api.php")
	r, err := c.LoginWithOptions(context.Background(), LoginOptions{CookieHeader: "session=ok", AssertUser: "Alice"})
	if err != nil || r.LgName != "Alice" {
		t.Fatalf("result=%+v err=%v", r, err)
	}
	if _, err = c.Get(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
}

func TestMultipartSurvivesBadToken(t *testing.T) {
	var token, uploads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
			fmt.Fprintf(w, `{"query":{"tokens":{"csrftoken":"token-%d"}}}`, token.Add(1))
			return
		}
		if err := r.ParseMultipartForm(1024); err != nil {
			t.Error(err)
			return
		}
		f, h, err := r.FormFile("file")
		if err != nil {
			t.Error(err)
			return
		}
		defer f.Close()
		body, _ := io.ReadAll(f)
		if string(body) != "file contents" || h.Header.Get("Content-Type") != "text/plain" {
			t.Errorf("body=%q headers=%v", body, h.Header)
		}
		if uploads.Add(1) == 1 {
			fmt.Fprint(w, `{"error":{"code":"badtoken"}}`)
			return
		}
		fmt.Fprint(w, `{"upload":{"result":"Success"}}`)
	}))
	defer srv.Close()
	c := New(srv.URL + "/api.php")
	_, err := c.PostWithToken(context.Background(), TokenCSRF, map[string]any{"action": "upload", "file": File{Filename: "file.txt", ContentType: "text/plain", Reader: strings.NewReader("file contents")}}, nil)
	if err != nil || uploads.Load() != 2 {
		t.Fatalf("err=%v uploads=%d", err, uploads.Load())
	}
}

func TestCookieFallbackClearsWrongUser(t *testing.T) {
	var checked atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch {
		case r.Form.Get("meta") == "userinfo":
			fmt.Fprint(w, `{"query":{"userinfo":{"id":3,"name":"Wrong"}}}`)
		case r.Form.Get("meta") == "tokens":
			if _, err := r.Cookie("session"); err == nil {
				t.Error("old cookie reached credential login")
			}
			fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"tok"}}}`)
		case r.Form.Get("action") == "login":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "new", Path: "/"})
			fmt.Fprint(w, `{"login":{"result":"Success","lguserid":7,"lgusername":"Alice"}}`)
		default:
			checked.Store(true)
			if cookie, err := r.Cookie("session"); err != nil || cookie.Value != "new" || r.Form.Get("assertuser") != "Alice" {
				t.Errorf("cookie=%v assertion=%q", cookie, r.Form.Get("assertuser"))
			}
			fmt.Fprint(w, `{}`)
		}
	}))
	defer srv.Close()
	c := New(srv.URL + "/api.php")
	r, err := c.LoginWithOptions(context.Background(), LoginOptions{Username: "Alice@bot", Password: "test-only", CookieHeader: "session=old", AssertUser: "Alice"})
	if err != nil || r.LgName != "Alice" {
		t.Fatalf("result=%+v err=%v", r, err)
	}
	if _, err = c.Get(context.Background(), nil); err != nil || !checked.Load() {
		t.Fatalf("query err=%v", err)
	}
	data, err := c.ExportCookies()
	if err != nil || !strings.Contains(string(data), `"value":"new"`) {
		t.Fatalf("export=%s err=%v", data, err)
	}
}

func TestClientLoginThenLogout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch r.Form.Get("action") {
		case "clientlogin":
			if r.Form.Get("logintoken") != "login-token" || r.Form.Get("username") != "Alice" || r.Form.Get("rememberMe") != "1" {
				t.Errorf("clientlogin params=%v", r.Form)
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "yes", Path: "/"})
			fmt.Fprint(w, `{"clientlogin":{"status":"PASS","username":"Alice"}}`)
		case "logout":
			if r.Form.Get("token") != "csrf-token" {
				t.Errorf("wrong CSRF token")
			}
			fmt.Fprint(w, `{}`)
		default:
			if r.Form.Get("meta") == "tokens" {
				if r.Form.Get("type") == "login" {
					fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"login-token"}}}`)
				} else {
					fmt.Fprint(w, `{"query":{"tokens":{"csrftoken":"csrf-token"}}}`)
				}
				return
			}
			if _, err := r.Cookie("session"); err == nil {
				t.Errorf("unexpected cookie after logout")
			}
			if r.Form.Get("assertuser") != "" {
				t.Errorf("unexpected assertion after logout")
			}
			fmt.Fprint(w, `{}`)
		}
	}))
	defer srv.Close()
	c := New(srv.URL + "/api.php")
	ctx := context.Background()
	if _, err := c.ClientLogin(ctx, "Alice", "test-only", srv.URL, map[string]any{"rememberMe": true}); err != nil {
		t.Fatal(err)
	}
	if err := c.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, nil); err != nil {
		t.Fatal(err)
	}
}
