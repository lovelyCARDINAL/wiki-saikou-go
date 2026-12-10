package mwapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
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

// WithCookiesChange observes server cookie updates and committed session changes.
// A logout reports the final cleared jar, not intermediate authentication cookies.
// Callbacks run serially without the authentication gate held. A newer jar may
// replace a pending notification. The caller must persist credentials securely.
func WithCookiesChange(fn func(http.CookieJar)) Option {
	return func(c *Client) { c.onCookiesChange = fn }
}

// WithLoginBootstrapCookies seeds isolated credential logins, including
// ClientLogin and relogin, at the original Action endpoint. Supply only
// site-access cookies (for example, a gateway cookie), not account cookies.
// It does not seed ordinary requests or imported-cookie verification.
func WithLoginBootstrapCookies(cookies ...*http.Cookie) Option {
	seeds := make([]*http.Cookie, 0, len(cookies))
	for _, cookie := range cookies {
		if cookie == nil {
			seeds = append(seeds, nil)
			continue
		}
		copy := *cookie
		seeds = append(seeds, &copy)
	}
	return func(c *Client) {
		c.loginBootstrap = make([]*http.Cookie, len(seeds))
		now := time.Now()
		for i, seed := range seeds {
			if seed == nil {
				continue
			}
			cookie := *seed
			if cookie.MaxAge > 0 {
				// Do not restart the configured lifetime on each relogin.
				cookie.Expires = addCookieAge(now, cookie.MaxAge)
				cookie.MaxAge = 0
			}
			c.loginBootstrap[i] = &cookie
		}
	}
}

func (c *Client) CookieJar() http.CookieJar {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.activeJar
}

// WithOrigin supplies the origin parameter used by MediaWiki's Foreign API.
// Go clients are not subject to browser CORS or browser cookie policy.
func WithOrigin(origin string) Option { return func(c *Client) { c.origin = origin } }

// ExportCookies serializes the managed jar as wiki-saikou/Fexios JSON.
// A caller-provided standard jar exposes only endpoint cookies, so exports
// from that jar cannot include hidden scopes or persistence metadata.
func (c *Client) ExportCookies() ([]byte, error) {
	c.mu.Lock()
	jar, endpoint := c.activeJar, c.endpoint
	c.mu.Unlock()
	if managed, ok := jar.(*managedJar); ok {
		return json.Marshal(managed.snapshot())
	}
	records := []CookieRecord{}
	hostOnly := true
	for _, cookie := range jar.Cookies(endpoint) {
		records = append(records, CookieRecord{Name: cookie.Name, Value: cookie.Value, Domain: endpoint.Hostname(), Path: defaultCookiePath(endpoint.Path), Secure: endpoint.Scheme == "https", HostOnly: &hostOnly})
	}
	return json.Marshal(records)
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
	// Params are additional action=login parameters, also used on relogin.
	Params map[string]any
	// Retry overrides the attempt budget for verification and login; other policy
	// settings inherit the client defaults. Bad-token recovery is always enabled.
	Retry *RetryPolicy
	// NoCache defaults to true. Set false to reuse an eligible login token.
	NoCache *bool
	// AutoReloginRetries overrides automatic session recoveries; zero disables them.
	AutoReloginRetries *int
}

func (c *Client) LoginWithOptions(ctx context.Context, opt LoginOptions) (*LoginResult, error) {
	if err := c.beginAuth(ctx); err != nil {
		return nil, err
	}
	var notify http.CookieJar
	defer func() { c.endAuth(notify) }()
	if (opt.Username == "") != (opt.Password == "") {
		return nil, fmt.Errorf("both MediaWiki credentials must be supplied")
	}
	jar, hasCookies, err := stageCookies(c.endpoint, opt.CookiesJSON, opt.Cookies, opt.CookieHeader)
	if err != nil {
		return nil, err
	}
	if !hasCookies && opt.Username == "" {
		return nil, fmt.Errorf("MediaWiki credentials or cookies are required")
	}
	config := c.resolveLoginConfig(opt)
	auto := c.keepLogin
	if opt.AutoRelogin != nil {
		auto = *opt.AutoRelogin
	}
	// Authenticate on a detached jar. Only commit a confirmed identity together
	// with its cookies, so other operations retain the complete old session.
	var staged *Client
	if hasCookies {
		staged = c.newAuthAttempt(jar)
	} else {
		staged = c.newCredentialAttempt()
	}
	finish := func(r *LoginResult) (*LoginResult, error) {
		if opt.AssertUser != "" && r.LgName != opt.AssertUser {
			return nil, fmt.Errorf("MediaWiki session does not match the expected user")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.publishLogin(staged.activeJar, r.LgName, opt.AssertUser, auto, opt.Username, opt.Password, config)
		notify = staged.activeJar
		return r, nil
	}
	if hasCookies {
		if opt.SkipVerification {
			return finish(&LoginResult{Result: "Success", LgName: opt.AssertUser})
		}
		var res struct {
			Query struct {
				UserInfo struct {
					ID   int             `json:"id"`
					Name string          `json:"name"`
					Anon json.RawMessage `json:"anon"`
				} `json:"userinfo"`
			} `json:"query"`
		}
		verify := config.retry
		if opt.Retry == nil {
			verify.Attempts = max(1, c.retryPolicy.Attempts)
		}
		resp, err := staged.do(ctx, http.MethodGet, map[string]any{"action": "query", "meta": "userinfo"}, doOptions{skipAssert: true, skipRelogin: true, retry: verify, forceAPIErr: true})
		apiErr, _ := IsMediaWikiApiError(err)
		if apiErr == nil && resp != nil {
			apiErr = responseApiError(resp)
		}
		if apiErr != nil {
			if !cookieUnauthenticated(apiErr) {
				return nil, apiErr
			}
		} else {
			if err != nil {
				return nil, err
			}
			if err := resp.Into(&res); err != nil {
				return nil, err
			}
			info := res.Query.UserInfo
			if info.ID > 0 && info.Name != "" && (info.Anon == nil || string(info.Anon) == "false") &&
				(opt.AssertUser == "" || opt.AssertUser == info.Name) {
				return finish(&LoginResult{Result: "Success", LgName: info.Name, LgUserID: info.ID})
			}
		}
		if opt.Username == "" || opt.Password == "" {
			return nil, fmt.Errorf("could not verify MediaWiki cookie session")
		}
		staged = c.newCredentialAttempt()
	}
	r, err := staged.login(ctx, opt.Username, opt.Password, config)
	if err != nil {
		return r, err
	}
	return finish(r)
}

func cookieUnauthenticated(e *MediaWikiApiError) bool {
	for _, item := range e.Errors {
		if item.Code != "readapidenied" && item.Code != "notloggedin" {
			return false
		}
	}
	return len(e.Errors) > 0
}

type requestState struct {
	endpoint *url.URL
	jar      http.CookieJar
	session  uint64
	version  uint64
}

type sessionJar struct {
	client  *Client
	jar     http.CookieJar
	epoch   uint64
	version uint64
	changed bool
}

func (j *sessionJar) Cookies(u *url.URL) []*http.Cookie { return j.jar.Cookies(u) }
func (j *sessionJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.client.mu.Lock()
	defer j.client.mu.Unlock()
	if j.client.sessionEpoch == j.epoch && j.client.reloginVersion == j.version {
		j.jar.SetCookies(u, cookies)
		j.changed = j.changed || len(cookies) != 0
	}
}

func (c *Client) requestSessionError(st requestState) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sessionEpoch != st.session {
		return ErrSessionChanged
	}
	if c.reloginVersion != st.version {
		return errSessionReplaced
	}
	return nil
}

func (c *Client) notifyCookies(st requestState) {
	if c.onCookiesChange == nil {
		return
	}
	c.mu.Lock()
	if c.sessionEpoch != st.session || c.reloginVersion != st.version {
		c.mu.Unlock()
		return
	}
	c.cookiePending = &st
	if c.cookieNotifying {
		c.mu.Unlock()
		return
	}
	c.cookieNotifying = true
	completed := false
	defer func() {
		if !completed {
			c.mu.Lock()
			c.cookieNotifying = false
			c.mu.Unlock()
		}
	}()
	for {
		next := c.cookiePending
		c.cookiePending = nil
		if next == nil {
			completed = true
			c.cookieNotifying = false
			c.mu.Unlock()
			return
		}
		if c.sessionEpoch != next.session || c.reloginVersion != next.version {
			continue
		}
		c.mu.Unlock()
		c.onCookiesChange(next.jar)
		c.mu.Lock()
	}
}

func (c *Client) beginAuth(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case c.authGate <- struct{}{}:
		// Cancellation and acquiring the gate may become ready together.
		if err := ctx.Err(); err != nil {
			<-c.authGate
			return err
		}
		return nil
	}
}

func (c *Client) endAuth(notify http.CookieJar) {
	c.mu.Lock()
	st := requestState{jar: notify, session: c.sessionEpoch, version: c.reloginVersion}
	c.mu.Unlock()
	<-c.authGate
	if notify != nil {
		c.notifyCookies(st)
	}
}

func (c *Client) resetSessionLocked(jar http.CookieJar) {
	c.loggedInUser, c.loginUser, c.loginPass = "", "", ""
	c.expectedUser = ""
	c.assertLoggedIn = false
	c.sessionEpoch++
	c.tokens = make(map[TokenType]string)
	c.tokenEpoch++
	c.activeJar = jar
}

// newCredentialAttempt starts fresh and never reads the active jar.
func (c *Client) newCredentialAttempt() *Client {
	jar := newManagedJar()
	if c.endpoint.String() == c.loginBootstrapEndpoint {
		jar.SetCookies(c.endpoint, c.loginBootstrap)
	}
	return c.newAuthAttempt(jar)
}

// newAuthAttempt copies immutable transport settings, not locks, identities,
// tokens, callbacks, or another account's cookie jar. the auth gate pins the endpoint.
func (c *Client) newAuthAttempt(jar http.CookieJar) *Client {
	return &Client{
		endpoint: c.endpoint, hc: c.hc, activeJar: jar, ua: c.ua,
		hooks: c.hooks, origin: c.origin, retryPolicy: c.retryPolicy,
		defaultParams: c.defaultParams, requestHeaders: c.requestHeaders,
		headerOrigin: c.headerOrigin, throwOnApiError: c.throwOnApiError,
		nodeForm: c.nodeForm, maxResponseBytes: c.maxResponseBytes,
		tokenRetry: c.tokenRetry, tokens: make(map[TokenType]string),
	}
}

func (c *Client) publishLogin(jar http.CookieJar, name, expected string, auto bool, user, pass string, config loginConfig) {
	c.mu.Lock()
	c.resetSessionLocked(jar)
	c.loggedInUser, c.expectedUser, c.assertLoggedIn = name, expected, auto
	if auto && user != "" && pass != "" {
		c.loginUser, c.loginPass, c.loginConfig = user, pass, config
	}
	c.mu.Unlock()
}

// SetBaseURL switches Action endpoints and discards the prior site session.
// Requests already in flight cannot update the new endpoint's cookies or tokens.
func (c *Client) SetBaseURL(endpoint string) error {
	u, err := parseActionEndpoint(endpoint)
	if err != nil {
		return err
	}
	if err := c.beginAuth(context.Background()); err != nil {
		return err
	}
	var notify http.CookieJar
	defer func() { c.endAuth(notify) }()
	c.mu.Lock()
	if c.endpoint.String() == u.String() {
		c.mu.Unlock()
		return nil
	}
	c.endpoint = u
	jar := newManagedJar()
	c.resetSessionLocked(jar)
	c.mu.Unlock()
	notify = jar
	return nil
}

// ClientLogin implements the single-step browser API login workflow in Go.
// The caller provides the required absolute login return URL.
func (c *Client) ClientLogin(ctx context.Context, user, pass, returnURL string, extra map[string]any) (*Response, error) {
	u, err := url.Parse(returnURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("invalid clientlogin return URL")
	}
	if err := c.beginAuth(ctx); err != nil {
		return nil, err
	}
	var notify http.CookieJar
	defer func() { c.endAuth(notify) }()
	staged := c.newCredentialAttempt()
	p := make(map[string]any, len(extra)+4)
	for k, v := range extra {
		p[k] = v
	}
	p["action"], p["username"], p["password"], p["loginreturnurl"] = "clientlogin", user, pass, returnURL
	resp, err := staged.PostWithToken(ctx, TokenLogin, p, &PostWithTokenOptions{TokenName: "logintoken"})
	if err != nil {
		return resp, err
	}
	if e := responseApiError(resp); e != nil {
		return resp, e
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
	if err := ctx.Err(); err != nil {
		return resp, err
	}
	c.publishLogin(staged.activeJar, out.Login.Username, "", c.keepLogin, "", "", loginConfig{})
	notify = staged.activeJar
	return resp, nil
}
