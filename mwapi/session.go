package mwapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
)

func WithHeaders(h http.Header) Option {
	return func(c *Client) { c.requestHeaders = h.Clone() }
}
func WithDefaultParams(p url.Values) Option {
	return func(c *Client) {
		c.defaultParams = make(url.Values, len(p))
		for k, v := range p {
			c.defaultParams[k] = append([]string(nil), v...)
		}
	}
}

// WithCookiesChange observes server cookie updates. The caller is responsible
// for persisting credentials securely and making the callback concurrency-safe.
func WithCookiesChange(fn func(http.CookieJar)) Option {
	return func(c *Client) { c.onCookiesChange = fn }
}
func (c *Client) CookieJar() http.CookieJar {
	c.jarMu.RLock()
	defer c.jarMu.RUnlock()
	return c.activeJar
}

// WithOrigin supplies the origin parameter used by MediaWiki's Foreign API.
// Go clients are not subject to browser CORS or browser cookie policy.
func WithOrigin(origin string) Option { return func(c *Client) { c.origin = origin } }

// ExportCookies serializes cookies applicable to this Action endpoint. Go's
// CookieJar interface does not expose expiry, path or domain on returned entries.
func (c *Client) ExportCookies() ([]byte, error) {
	return json.Marshal(c.CookieJar().Cookies(c.endpoint))
}

type LoginOptions struct {
	Username, Password string
	Cookies            []*http.Cookie
	CookieHeader       string
	CookiesJSON        []byte
	AssertUser         string
	SkipVerification   bool
	// AutoRelogin defaults to the client's keep-login setting.
	AutoRelogin *bool
}

func (c *Client) LoginWithOptions(ctx context.Context, opt LoginOptions) (*LoginResult, error) {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	if (opt.Username == "") != (opt.Password == "") {
		return nil, fmt.Errorf("both MediaWiki credentials must be supplied")
	}
	if len(opt.CookiesJSON) > 0 {
		var cookies []*http.Cookie
		if err := json.Unmarshal(opt.CookiesJSON, &cookies); err != nil {
			return nil, fmt.Errorf("invalid serialized MediaWiki cookies")
		}
		opt.Cookies = append(append([]*http.Cookie(nil), opt.Cookies...), cookies...)
	}
	for _, cookie := range opt.Cookies {
		if cookie == nil || cookie.Valid() != nil {
			return nil, fmt.Errorf("invalid MediaWiki cookie")
		}
	}
	if len(opt.Cookies) == 0 && opt.CookieHeader == "" && opt.Username == "" {
		return nil, fmt.Errorf("MediaWiki credentials or cookies are required")
	}
	auto := c.keepLogin
	if opt.AutoRelogin != nil {
		auto = *opt.AutoRelogin
	}
	finish := func(r *LoginResult) (*LoginResult, error) {
		if opt.AssertUser != "" && r.LgName != opt.AssertUser {
			c.clearSession()
			return nil, fmt.Errorf("MediaWiki session does not match the expected user")
		}
		c.mu.Lock()
		c.assertLoggedIn = auto
		c.loggedInUser = r.LgName
		c.expectedUser = opt.AssertUser
		if !auto {
			c.loggedInUser = ""
			c.loginUser = ""
			c.loginPass = ""
		} else if opt.Username != "" && opt.Password != "" {
			c.loginUser = opt.Username
			c.loginPass = opt.Password
		}
		c.mu.Unlock()
		return r, nil
	}
	if len(opt.Cookies) > 0 || opt.CookieHeader != "" {
		cookies := append([]*http.Cookie(nil), opt.Cookies...)
		if opt.CookieHeader != "" {
			req := &http.Request{Header: http.Header{"Cookie": []string{opt.CookieHeader}}}
			parsed := req.Cookies()
			if len(parsed) == 0 {
				return nil, fmt.Errorf("invalid MediaWiki cookie header")
			}
			cookies = append(cookies, parsed...)
		}
		c.clearSession()
		jar := c.CookieJar()
		jar.SetCookies(c.endpoint, cookies)
		if c.onCookiesChange != nil {
			c.onCookiesChange(jar)
		}
		if opt.SkipVerification {
			return finish(&LoginResult{Result: "Success", LgName: opt.AssertUser})
		}
		var res struct {
			Query struct {
				UserInfo struct {
					ID   int    `json:"id"`
					Name string `json:"name"`
				} `json:"userinfo"`
			} `json:"query"`
		}
		resp, err := c.do(ctx, http.MethodGet, map[string]any{"action": "query", "meta": "userinfo"}, doOptions{skipAssert: true, skipRelogin: true})
		if err == nil {
			err = resp.Into(&res)
		}
		if err == nil && res.Query.UserInfo.ID > 0 && (opt.AssertUser == "" || opt.AssertUser == res.Query.UserInfo.Name) {
			return finish(&LoginResult{Result: "Success", LgName: res.Query.UserInfo.Name, LgUserID: res.Query.UserInfo.ID})
		}
		c.clearSession()
		if opt.Username == "" || opt.Password == "" {
			return nil, fmt.Errorf("could not verify MediaWiki cookie session")
		}
	}
	r, err := c.login(ctx, opt.Username, opt.Password)
	if err != nil {
		return r, err
	}
	return finish(r)
}

func (c *Client) clearSession() {
	c.mu.Lock()
	c.loggedInUser, c.loginUser, c.loginPass = "", "", ""
	c.expectedUser = ""
	c.assertLoggedIn = false
	c.mu.Unlock()
	c.InvalidateAllTokens()
	jar, _ := cookiejar.New(nil)
	c.jarMu.Lock()
	c.activeJar = jar
	c.jarMu.Unlock()
	if c.onCookiesChange != nil {
		c.onCookiesChange(jar)
	}
}

// ClientLogin implements the single-step browser API login workflow in Go.
// The caller provides the required absolute login return URL.
func (c *Client) ClientLogin(ctx context.Context, user, pass, returnURL string, extra map[string]any) (*Response, error) {
	u, err := url.Parse(returnURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("invalid clientlogin return URL")
	}
	c.authMu.Lock()
	defer c.authMu.Unlock()
	c.InvalidateToken(TokenLogin)
	p := make(map[string]any, len(extra)+4)
	for k, v := range extra {
		p[k] = v
	}
	p["action"], p["username"], p["password"], p["loginreturnurl"] = "clientlogin", user, pass, returnURL
	resp, err := c.PostWithToken(ctx, TokenLogin, p, &PostWithTokenOptions{TokenName: "logintoken"})
	if err != nil {
		return resp, err
	}
	var out struct {
		Login struct{ Status, Username string } `json:"clientlogin"`
	}
	if err := resp.Into(&out); err != nil {
		return resp, err
	}
	if out.Login.Status != "PASS" {
		return resp, fmt.Errorf("MediaWiki clientlogin did not pass: %s", out.Login.Status)
	}
	c.InvalidateAllTokens()
	c.mu.Lock()
	c.loginUser, c.loginPass, c.expectedUser = "", "", ""
	c.loggedInUser = out.Login.Username
	c.assertLoggedIn = true
	c.mu.Unlock()
	return resp, nil
}
