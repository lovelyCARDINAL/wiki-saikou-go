package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCLISession(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("WIKISAIKOU_PASSWORD", "not-used")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		switch {
		case r.Form.Get("type") == "login":
			http.SetCookie(w, &http.Cookie{Name: "bootstrap", Value: "only", Path: "/"})
			fmt.Fprint(w, `{"query":{"tokens":{"logintoken":"a"}}}`)
		case r.Form.Get("action") == "login":
			if r.Form.Get("lgname") == "Bob@cli" {
				fmt.Fprint(w, `{"login":{"result":"Success","lgusername":"Bob"}}`)
				return
			}
			if r.Form.Get("lgname") != "Alice@cli" || r.Form.Get("lgpassword") != "example-secret" {
				t.Error("unexpected credentials")
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "alice", Path: "/"})
			fmt.Fprint(w, `{"login":{"result":"Success","lgusername":"Alice"}}`)
		case r.Method == http.MethodGet && r.Form.Get("meta") == "userinfo":
			c, err := r.Cookie("session")
			if err != nil || c.Value != "alice" || r.Form.Get("assertuser") != "Alice" {
				fmt.Fprint(w, `{"error":{"code":"assertuserfailed","info":"no session"}}`)
				return
			}
			fmt.Fprint(w, `{"query":{"userinfo":{"id":1,"name":"Alice"}}}`)
		case r.Form.Get("type") == "csrf":
			fmt.Fprint(w, `{"query":{"tokens":{"csrftoken":"b"}}}`)
		case r.Form.Get("action") == "logout":
			if r.Form.Get("token") != "b" {
				t.Error("missing logout token")
			}
			fmt.Fprint(w, `{"logout":""}`)
		case r.Form.Get("action") == "error":
			fmt.Fprint(w, `{"error":{"code":"test-error","info":"Message"}}`)
		case r.Form.Get("action") == "gateway":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, "<html>bad gateway</html>")
		case r.Form.Get("action") == "rotate":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "rotated", Path: "/"})
			fmt.Fprint(w, `{"query":{}}`)
		case r.Form.Get("action") == "check":
			c, err := r.Cookie("session")
			if err != nil || c.Value != "rotated" || r.Form.Get("assertuser") != "Alice" {
				t.Error("updated cookie and saved identity did not survive another command")
			}
			fmt.Fprint(w, `{"query":{}}`)
		default:
			c, err := r.Cookie("session")
			if err != nil || c.Value != "alice" || r.Form.Get("assertuser") != "Alice" {
				t.Error("missing saved session or assertion")
			}
			if r.Method != http.MethodPost || r.Form.Get("list") != "a|b" {
				t.Error("expected POST with MediaWiki pipe-separated params")
			}
			fmt.Fprint(w, `{"query":{"userinfo":{"name":"Alice"}}}`)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	in := strings.NewReader("example-secret\r\n")
	var out, stderr bytes.Buffer
	if err := run(ctx, []string{"login", "--endpoint", srv.URL, "--username", "Alice@cli", "--profile", "example", "--password-stdin"}, in, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 || !strings.Contains(stderr.String(), "Logged in as Alice") {
		t.Fatal("expected login diagnostics only on stderr")
	}
	p, err := profilePath("example")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil || bytes.Contains(data, []byte("example-secret")) {
		t.Fatal("password was saved, or profile could not be read")
	}
	if err := run(ctx, []string{"login", "--endpoint", srv.URL, "--username", "Bob@cli", "--profile", "example"}, in, &out, &stderr); err == nil {
		t.Fatal("token-phase cookie alone must not verify a login")
	}
	after, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(data, after) {
		t.Fatal("unverified login overwrote the existing profile")
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("profile must be writable and readable by its owner only")
		}
	}
	if err := run(ctx, []string{"api", "--profile", "example", "--method", "POST", "action=query", "list=a", "list=b"}, in, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "{\"query\":{\"userinfo\":{\"name\":\"Alice\"}}}\n" {
		t.Fatalf("unexpected API output: %q", got)
	}
	out.Reset()
	if err := run(ctx, []string{"api", "--endpoint", srv.URL, "action=error"}, in, &out, &stderr); err == nil || !strings.Contains(out.String(), "test-error") {
		t.Fatal("API errors should preserve JSON and return an error")
	}
	out.Reset()
	if err := run(ctx, []string{"api", "--endpoint", srv.URL, "action=gateway"}, in, &out, &stderr); err == nil || out.Len() != 0 {
		t.Fatal("non-JSON HTTP errors must not write to stdout")
	}
	for _, action := range []string{"rotate", "check"} {
		if err := run(ctx, []string{"api", "--profile", "example", "action=" + action}, in, &out, &stderr); err != nil {
			t.Fatal(err)
		}
	}

	if err := run(ctx, []string{"logout", "--profile", "example"}, in, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("local profile was not removed")
	}
}

func TestCLIRejectsUnsafeSessionTargets(t *testing.T) {
	if _, err := profilePath("../other"); err == nil {
		t.Fatal("expected invalid profile name")
	}
	if _, err := newClient("http://example.org/w/api.php", true); err == nil {
		t.Fatal("credentials must not go over cleartext HTTP on a remote host")
	}
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("cross-origin redirect should not be followed")
		fmt.Fprint(w, "{}")
	}))
	defer dest.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	if err := run(context.Background(), []string{"api", "--endpoint", srv.URL, "action=query"}, strings.NewReader(""), io.Discard, io.Discard); err == nil {
		t.Fatal("cross-origin redirect should return an error")
	}
}

func TestProfileLockSerializesMutations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile-example.json")
	unlock, err := lockProfile(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	other, err := lockProfile(ctx, path)
	if other != nil {
		other()
	}
	unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("same profile should remain locked until released: %v", err)
	}

	other, err = lockProfile(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	other()
}

func TestLoginPasswordNonInteractive(t *testing.T) {
	for _, tc := range []struct {
		name, input, env, want string
		stdin                  bool
	}{
		{"environment", "not read", "env-secret", "env-secret", false},
		{"pipe overrides environment", "pipe-secret\r\n", "env-secret", "pipe-secret", true},
		{"empty without terminal", "", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			password, err := loginPassword(strings.NewReader(tc.input), &stderr, tc.env, tc.stdin)
			if (err == nil) != (tc.want != "") || password != tc.want || stderr.Len() != 0 {
				t.Error("unexpected non-interactive password behavior")
			}
		})
	}
}

func TestCLILocalhostUsesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host, _, _ := net.SplitHostPort(r.Host); host != "localhost" {
			t.Errorf("expected localhost Host, got %q", r.Host)
		}
		fmt.Fprint(w, `{"query":{}}`)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = net.JoinHostPort("localhost", u.Port())
	c, err := newClient(u.String(), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), url.Values{"action": {"query"}}); err != nil {
		t.Fatal(err)
	}
}

func TestMalformedProfileEndpointError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile-test.json")
	if err := os.WriteFile(path, []byte(`{"username":"Alice","cookies":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, err := loadClient(context.Background(), path)
	if err == nil || !strings.Contains(err.Error(), "local profile; run wiki login again") {
		t.Fatalf("expected profile-specific diagnostic, got %v", err)
	}
}

func TestLogoutRemovesMalformedProfile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("HOME", dir)
	path, err := profilePath("broken")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{invalid json"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"logout", "--profile", "broken"}, strings.NewReader(""), io.Discard, io.Discard); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("logout should report the malformed profile: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("malformed profile was not removed: %v", err)
	}
}
