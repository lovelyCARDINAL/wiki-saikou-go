package mwapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type LoginResult struct {
	Result     string `json:"result"`
	LgUserID   int    `json:"lguserid"`
	LgName     string `json:"lgusername"`
	Reason     string `json:"reason,omitempty"`
	ReasonCode string `json:"-"`
}

func (r *LoginResult) UnmarshalJSON(data []byte) error {
	type plain LoginResult
	out := struct {
		*plain
		Reason json.RawMessage `json:"reason"`
	}{plain: (*plain)(r)}
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	r.Reason, r.ReasonCode = "", ""
	if len(out.Reason) == 0 || string(out.Reason) == "null" {
		return nil
	}
	if err := json.Unmarshal(out.Reason, &r.Reason); err == nil {
		return nil
	}
	var reason struct{ Code, Text string }
	if err := json.Unmarshal(out.Reason, &reason); err != nil {
		return err
	}
	r.Reason, r.ReasonCode = reason.Text, reason.Code
	if r.Reason == "" {
		r.Reason = r.ReasonCode
	}
	return nil
}

type loginConfig struct {
	params          map[string]any
	retry           RetryPolicy
	noCache         bool
	reloginAttempts int
}

func (c *Client) resolveLoginConfig(opt LoginOptions) loginConfig {
	retry := c.retryPolicy
	if retry.Attempts < 1 {
		retry.Attempts = c.tokenRetry
	}
	if opt.Retry != nil {
		retry = *opt.Retry
		if retry.Attempts < 1 {
			retry.Attempts = c.tokenRetry
		}
	}
	cfg := loginConfig{retry: retry, noCache: true, reloginAttempts: c.reloginRetry}
	if opt.NoCache != nil {
		cfg.noCache = *opt.NoCache
	}
	if opt.AutoReloginRetries != nil {
		cfg.reloginAttempts = max(0, *opt.AutoReloginRetries)
	}
	cfg.params = make(map[string]any, len(opt.Params))
	for k, v := range opt.Params {
		switch list := v.(type) {
		case []string:
			v = append([]string(nil), list...)
		case []any:
			v = append([]any(nil), list...)
		}
		cfg.params[k] = v
	}
	return cfg
}

func (c *Client) Login(ctx context.Context, user, pass string) (*LoginResult, error) {
	return c.LoginWithOptions(ctx, LoginOptions{Username: user, Password: pass})
}

// login authenticates an isolated candidate; callers publish it separately.
func (c *Client) login(ctx context.Context, user, pass string, cfg loginConfig) (*LoginResult, error) {
	var lastErr error
	for attempt := 0; attempt < cfg.retry.Attempts; attempt++ {
		tok, err := c.getToken(ctx, TokenLogin, cfg.noCache)
		var result *LoginResult
		if err == nil {
			p := make(map[string]any, len(cfg.params)+4)
			for k, v := range cfg.params {
				p[k] = v
			}
			p["action"], p["lgname"], p["lgpassword"], p["lgtoken"] = "login", user, pass, tok
			var resp *Response
			resp, err = c.do(ctx, http.MethodPost, p, doOptions{skipRelogin: true, skipAssert: true})
			if err == nil {
				if e := responseApiError(resp); e != nil {
					err = e
				} else {
					var out struct {
						Login LoginResult `json:"login"`
					}
					if err := resp.Into(&out); err != nil {
						return nil, err
					}
					result = &out.Login
					switch strings.ToLower(result.Result) {
					case "success":
						return result, nil
					case "needtoken", "wrongtoken":
						err = &MediaWikiApiError{Code: strings.ToLower(result.Result), Message: result.Reason}
					default:
						return result, fmt.Errorf("login failed: %s", firstNonEmpty(result.Reason, result.Result, "missing status"))
					}
				}
			}
		}
		lastErr = err
		apiErr, isAPI := IsMediaWikiApiError(err)
		bad := isAPI && apiErr.hasCode(isTokenErrorCode)
		if bad {
			c.InvalidateToken(TokenLogin)
		}
		if !bad && (cfg.retry.ShouldRetry == nil || !cfg.retry.ShouldRetry(err, attempt)) {
			return result, err
		}
		if attempt+1 < cfg.retry.Attempts {
			if err := waitRetry(ctx, cfg.retry, err, attempt); err != nil {
				return nil, err
			}
		}
	}
	return nil, fmt.Errorf("login retry exhausted: %w", lastErr)
}

func (c *Client) Relogin(ctx context.Context) error {
	c.mu.Lock()
	session, version := c.sessionEpoch, c.reloginVersion
	c.mu.Unlock()
	return c.recoverSession(ctx, session, version)
}

func (c *Client) recoverSession(ctx context.Context, session, version uint64) error {
	key := fmt.Sprintf("relogin:%d:%d", session, version)
	pending := c.tokenSF().DoChan(key, func() (any, error) {
		timeout := c.hc.Timeout
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		shared, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		if err := c.beginAuth(shared); err != nil {
			return nil, err
		}
		var notify http.CookieJar
		defer func() { c.endAuth(notify) }()
		c.mu.Lock()
		if c.sessionEpoch != session {
			c.mu.Unlock()
			return nil, ErrSessionChanged
		}
		if c.reloginVersion != version {
			c.mu.Unlock()
			return nil, nil
		}
		user, pass, expected, cfg := c.loginUser, c.loginPass, firstNonEmpty(c.expectedUser, c.loggedInUser), c.loginConfig
		c.mu.Unlock()
		if user == "" || pass == "" {
			return nil, fmt.Errorf("relogin requested but no stored credentials")
		}
		staged := c.newCredentialAttempt()
		r, err := staged.login(shared, user, pass, cfg)
		if err != nil {
			return nil, err
		}
		if err := shared.Err(); err != nil {
			return nil, err
		}
		if expected != "" && r.LgName != expected {
			return nil, fmt.Errorf("MediaWiki relogin does not match the expected user")
		}
		c.mu.Lock()
		c.activeJar = staged.activeJar
		c.loggedInUser = r.LgName
		c.tokens = make(map[TokenType]string)
		c.tokenEpoch++
		c.reloginVersion++
		c.mu.Unlock()
		notify = staged.activeJar
		return nil, nil
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case result := <-pending:
		if err := ctx.Err(); err != nil {
			return err
		}
		return result.Err
	}
}

func (c *Client) Logout(ctx context.Context) error {
	if err := c.beginAuth(ctx); err != nil {
		return err
	}
	defer func() {
		jar := newManagedJar()
		c.mu.Lock()
		c.resetSessionLocked(jar)
		c.mu.Unlock()
		c.endAuth(jar)
	}()
	// Logout uses the current cookies and any cached CSRF token, but only the
	// final cleared session is reported to cookie callbacks.
	c.mu.Lock()
	staged := c.newAuthAttempt(c.activeJar)
	if token := c.tokens[TokenCSRF]; token != "" {
		staged.tokens[TokenCSRF] = token
	}
	c.mu.Unlock()
	resp, err := staged.postWithToken(ctx, TokenCSRF, map[string]any{"action": "logout"}, nil, true)
	if err != nil {
		return err
	}
	if e := responseApiError(resp); e != nil {
		return e
	}
	return nil
}
