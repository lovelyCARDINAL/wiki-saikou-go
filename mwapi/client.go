package mwapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

var errSessionReplaced = fmt.Errorf("%w: credentials refreshed", ErrSessionChanged)

type Option func(*Client)

func WithUserAgent(ua string) Option {
	return func(c *Client) {
		if ua != "" {
			c.ua = ua
		}
	}
}

func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			local := *hc
			c.hc = &local
		}
	}
}

func WithTransport(rt http.RoundTripper) Option {
	return func(c *Client) {
		if c.hc == nil {
			return
		}
		if rt != nil {
			c.hc.Transport = rt
		}
	}
}

func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if c.hc == nil {
			return
		}
		if d >= 0 {
			c.hc.Timeout = d
		}
	}
}

func WithThrowOnApiError(v bool) Option {
	return func(c *Client) {
		c.throwOnApiError = v
	}
}

func WithKeepLogin(v bool) Option {
	return func(c *Client) {
		c.keepLogin = v
	}
}

func WithReloginRetry(n int) Option {
	return func(c *Client) {
		if n >= 0 {
			c.reloginRetry = n
		}
	}
}

func WithTokenRetry(n int) Option {
	return func(c *Client) {
		if n > 0 {
			c.tokenRetry = n
		}
	}
}

// WithRetryPolicy configures opt-in general retries for Get and Post.
func WithRetryPolicy(policy RetryPolicy) Option {
	return func(c *Client) { c.retryPolicy = policy }
}

// WithMaxResponseBytes sets the Action response size limit. Zero disables it.
func WithMaxResponseBytes(n int64) Option {
	return func(c *Client) {
		if n >= 0 {
			c.maxResponseBytes = n
		}
	}
}

// WithNodeFormEncoding sends Action POSTs as multipart, as wiki-saikou does.
func WithNodeFormEncoding() Option {
	return func(c *Client) { c.nodeForm = true }
}

type Client struct {
	hooks             Hooks
	activeJar         http.CookieJar
	expectedUser      string
	tokenEpoch        uint64
	tokenRevision     map[TokenType]uint64
	tokenInvalidation map[TokenType]uint64
	cookiePending     *requestState
	cookieNotifying   bool
	origin            string
	retryPolicy       RetryPolicy
	defaultParams     url.Values
	requestHeaders    http.Header
	onCookiesChange   func(http.CookieJar)
	assertLoggedIn    bool
	authGate          chan struct{}
	sessionEpoch      uint64
	reloginVersion    uint64
	loginConfig       loginConfig
	nodeForm          bool
	maxResponseBytes  int64
	headerOrigin      string

	loginBootstrap         []*http.Cookie
	loginBootstrapEndpoint string

	endpoint *url.URL
	hc       *http.Client
	ua       string

	throwOnApiError bool
	keepLogin       bool
	reloginRetry    int
	tokenRetry      int

	mu     sync.Mutex
	tokens map[TokenType]string
	_sf    *singleflight.Group

	loggedInUser string
	loginUser    string
	loginPass    string
}

func New(endpoint string, opts ...Option) *Client {
	c, err := NewClient(endpoint, opts...)
	if err != nil {
		panic(err)
	}
	return c
}

func parseActionEndpoint(endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("invalid endpoint URL (expect an absolute HTTP(S) URL without credentials)")
	}
	return u, nil
}

func NewClient(endpoint string, opts ...Option) (*Client, error) {
	u, err := parseActionEndpoint(endpoint)
	if err != nil {
		return nil, err
	}

	jar := newManagedJar()
	hc := &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
	}

	c := &Client{
		endpoint:         u,
		authGate:         make(chan struct{}, 1),
		headerOrigin:     u.Scheme + "://" + u.Host,
		maxResponseBytes: 32 << 20,
		hc:               hc,
		ua:               "mwapi-go/0.1",
		throwOnApiError:  false,
		keepLogin:        true,
		reloginRetry:     3,
		tokenRetry:       3,
		tokens:           map[TokenType]string{},
	}

	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}

	if c.hc == nil {
		c.hc = hc
	}
	if c.hc.Jar == nil {
		c.hc.Jar = newManagedJar()
	}

	for _, cookie := range c.loginBootstrap {
		if cookie == nil || cookie.Valid() != nil {
			return nil, fmt.Errorf("invalid MediaWiki login bootstrap cookie")
		}
	}
	c.loginBootstrapEndpoint = u.String()
	c.activeJar = c.hc.Jar
	return c, nil
}

func (c *Client) Get(ctx context.Context, p any) (*Response, error) {
	return c.GetWithOptions(ctx, p, nil)
}

func (c *Client) Post(ctx context.Context, p any) (*Response, error) {
	return c.PostWithOptions(ctx, p, nil)
}

type RequestOptions struct {
	Hooks   Hooks
	Retry   *RetryPolicy
	Headers http.Header
}

func (c *Client) GetWithOptions(ctx context.Context, p any, opt *RequestOptions) (*Response, error) {
	return c.request(ctx, http.MethodGet, p, opt)
}
func (c *Client) PostWithOptions(ctx context.Context, p any, opt *RequestOptions) (*Response, error) {
	return c.request(ctx, http.MethodPost, p, opt)
}

func (c *Client) request(ctx context.Context, method string, p any, opt *RequestOptions) (*Response, error) {
	policy := c.retryPolicy
	var header http.Header
	var hooks Hooks
	if opt != nil {
		if opt.Retry != nil {
			policy = *opt.Retry
		}
		header = opt.Headers
		hooks = opt.Hooks
	}
	return c.do(ctx, method, p, doOptions{headers: header, retry: policy, hooks: hooks})
}

type doOptions struct {
	hooks   Hooks
	retry   RetryPolicy
	headers http.Header

	skipAssert  bool
	skipRelogin bool
	session     *uint64
	forceAPIErr bool
}

func (c *Client) do(ctx context.Context, method string, p any, opt doOptions) (*Response, error) {
	np, err := normalizeActionParams(p, c.nodeForm && method == http.MethodPost)
	if err != nil {
		return nil, err
	}

	np.Values = cloneValues(np.Values)
	for key, value := range c.defaultParams {
		if !np.explicit[key] {
			np.Values[key] = append([]string(nil), value...)
		}
	}
	action := strings.ToLower(np.Values.Get("action"))
	meta := strings.ToLower(np.Values.Get("meta"))
	typ := strings.ToLower(np.Values.Get("type"))

	shouldSkipAssert := opt.skipAssert || action == "login" || action == "clientlogin" || action == "logout" ||
		(action == "query" && meta == "tokens" && strings.Contains(typ, "login"))
	c.mu.Lock()
	session := c.sessionEpoch
	if opt.session != nil && session != *opt.session {
		c.mu.Unlock()
		return nil, ErrSessionChanged
	}
	maxRelogin := 0
	explicitAssert := np.explicit["assertuser"] || np.explicit["assert"] || np.Values.Has("assertuser") || np.Values.Has("assert") ||
		c.endpoint.Query().Has("assertuser") || c.endpoint.Query().Has("assert")
	if !opt.skipRelogin && !shouldSkipAssert && c.assertLoggedIn && c.loginUser != "" {
		maxRelogin = c.loginConfig.reloginAttempts
	}
	c.mu.Unlock()

	if len(np.Files) > 0 && (maxRelogin > 0 || opt.retry.Attempts > 1) {
		np, err = snapshotFiles(np)
		if err != nil {
			return nil, err
		}
	}
	// General failures consume one budget for the entire operation, including
	// any session recovery. A rejected assertion itself is handled separately.
	regularRetries := 0
	for attempt := 0; attempt <= maxRelogin; attempt++ {
		for {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			c.mu.Lock()
			if c.sessionEpoch != session {
				c.mu.Unlock()
				return nil, ErrSessionChanged
			}
			st := requestState{endpoint: c.endpoint, jar: c.activeJar, session: session, version: c.reloginVersion}
			epoch, version := c.tokenEpoch, c.reloginVersion
			wire := np
			hasAssert := explicitAssert
			if !shouldSkipAssert && !explicitAssert && c.assertLoggedIn {
				wire.Values = cloneValues(np.Values)
				if c.loggedInUser != "" {
					wire.Values.Set("assertuser", c.loggedInUser)
				} else {
					wire.Values.Set("assert", "user")
				}
				hasAssert = true
			}
			c.mu.Unlock()
			resp, err := c.doOnce(ctx, method, wire, opt.headers, opt.hooks, st)
			if resp != nil {
				resp.tokenEpoch = epoch
			}
			apiErr, _ := IsMediaWikiApiError(err)
			if err == nil && resp != nil {
				apiErr = responseApiError(resp)
				if opt.forceAPIErr && apiErr != nil {
					err = apiErr
				}
			}
			assertionFailed := hasAssert && apiErr != nil && apiErr.hasCode(isAssertUserFailedCode)

			if errors.Is(err, errSessionReplaced) && method == http.MethodGet && attempt < maxRelogin {
				break
			}
			if errors.Is(err, ErrSessionChanged) {
				return nil, err
			}
			if assertionFailed {
				if attempt == maxRelogin || maxRelogin == 0 {
					return resp, err
				}
				if recoveryErr := c.recoverSession(ctx, session, version); recoveryErr != nil {
					return resp, errors.Join(apiErr, recoveryErr)
				}
				break
			}
			if err == nil || regularRetries+1 >= opt.retry.Attempts || opt.retry.ShouldRetry == nil || !opt.retry.ShouldRetry(err, regularRetries) {
				return resp, err
			}
			if err := waitRetry(ctx, opt.retry, err, regularRetries); err != nil {
				return resp, err
			}
			regularRetries++
		}
	}

	return nil, fmt.Errorf("MediaWiki session recovery exhausted")
}

func (c *Client) doOnce(ctx context.Context, method string, np normalizedParams, headers http.Header, hooks Hooks, st requestState) (*Response, error) {
	req, err := c.buildRequest(ctx, method, np.replay(), st.endpoint)
	if err != nil {
		return nil, err
	}

	crossSite := st.endpoint.Scheme+"://"+st.endpoint.Host != c.headerOrigin
	for i, h := range []http.Header{c.requestHeaders, headers} {
		for k, values := range h {
			key := http.CanonicalHeaderKey(k)
			if i == 0 && crossSite {
				continue
			}
			req.Header[key] = append([]string(nil), values...)
		}
	}
	if err := runHooks(req, "before request", c.hooks.BeforeRequest, hooks.BeforeRequest); err != nil {
		return nil, err
	}
	// Action requests can carry a token or login credentials in the body as
	// well as headers. A hook may customize the request, not switch its origin.
	allowed := func(u *url.URL) bool { return sameOrigin(u, st.endpoint) }
	if !requestInScope(req, allowed) {
		return nil, fmt.Errorf("Action request hook changed or removed the request origin")
	}
	if err := c.requestSessionError(st); err != nil {
		return nil, err
	}
	hc := scopedHTTPClient(c.hc, allowed)
	jar := &sessionJar{client: c, jar: st.jar, epoch: st.session, version: st.version}
	hc.Jar = jar
	res, err := hc.Do(req)
	if err == nil {
		defer func() {
			if res.Body != nil {
				res.Body.Close()
			}
		}()
	}
	if jar.changed {
		c.notifyCookies(st)
	}
	if err != nil {
		return nil, err
	}
	if err := c.requestSessionError(st); err != nil {
		return nil, err
	}

	if err := runHooks(res, "after raw response", c.hooks.AfterRawResponse, hooks.AfterRawResponse); err != nil {
		return nil, err
	}
	if res.Body == nil {
		res.Body = http.NoBody
	}
	body, err := readResponseBody(res.Body, c.maxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("read MediaWiki Action response: %w", err)
	}
	if err := c.requestSessionError(st); err != nil {
		return nil, err
	}

	resp := &Response{
		StatusCode: res.StatusCode,
		Header:     res.Header.Clone(),
		Raw:        json.RawMessage(body),
	}

	// Best-effort parse the minimal envelope fields.
	decodeErr := decodeEnvelope(body, &resp.Envelope)
	hookErr := runHooks(resp, "after response", c.hooks.AfterResponse, hooks.AfterResponse)
	if err := c.requestSessionError(st); err != nil {
		return nil, err
	}
	if hookErr != nil {
		return resp, hookErr
	}
	var apiErr error
	if c.throwOnApiError {
		if e := responseApiError(resp); e != nil {
			apiErr = e
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp, &HTTPError{StatusCode: resp.StatusCode, Header: resp.Header, Cause: errors.Join(decodeErr, apiErr)}
	}
	if apiErr != nil {
		return resp, apiErr
	}
	if decodeErr != nil {
		return resp, fmt.Errorf("decode MediaWiki Action response: %w", decodeErr)
	}
	return resp, nil
}

func (c *Client) buildRequest(ctx context.Context, method string, np normalizedParams, endpoint *url.URL) (*http.Request, error) {
	base := *endpoint
	baseQuery := base.Query()
	if c.origin != "" && !baseQuery.Has("origin") && !np.Values.Has("origin") {
		baseQuery.Set("origin", c.origin)
	}

	if method == http.MethodGet {
		merged := mergeQuery(baseQuery, np.Values, nil)
		base.RawQuery = merged.Encode()
		req, err := http.NewRequestWithContext(ctx, method, base.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", c.ua)
		return req, nil
	}

	if c.nodeForm && np.Values.Has("origin") {
		baseQuery.Set("origin", np.Values.Get("origin"))
		np.Values = cloneValues(np.Values)
		np.Values.Del("origin")
	}
	// POST: body wins if the same key exists in endpoint query.
	if len(np.Values) > 0 {
		for k := range np.Values {
			baseQuery.Del(k)
		}
	}
	base.RawQuery = baseQuery.Encode()

	var body io.Reader
	contentType := "application/x-www-form-urlencoded"

	if len(np.Files) == 0 && !c.nodeForm {
		body = strings.NewReader(np.Values.Encode())
	} else {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for k, vs := range np.Values {
			for _, v := range vs {
				if err := w.WriteField(k, v); err != nil {
					return nil, err
				}
			}
		}
		for _, f := range np.Files {
			filename := f.File.Filename
			if filename == "" {
				filename = f.Field
			}
			header := make(textproto.MIMEHeader)
			header.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{"name": f.Field, "filename": filename}))
			contentType := f.File.ContentType
			if contentType == "" {
				contentType = "application/octet-stream"
			}
			header.Set("Content-Type", contentType)
			fw, err := w.CreatePart(header)
			if err != nil {
				_ = w.Close()
				return nil, err
			}
			if _, err := io.Copy(fw, f.File.Reader); err != nil {
				_ = w.Close()
				return nil, err
			}
		}
		_ = w.Close()
		body = &buf
		contentType = w.FormDataContentType()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", c.ua)
	return req, nil
}

func mergeQuery(base url.Values, overlay url.Values, omitKeys map[string]struct{}) url.Values {
	out := url.Values{}
	for k, vs := range base {
		if omitKeys != nil {
			if _, ok := omitKeys[k]; ok {
				continue
			}
		}
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	for k, vs := range overlay {
		if omitKeys != nil {
			if _, ok := omitKeys[k]; ok {
				continue
			}
		}
		// For safety, use Set (single value) for overlay.
		if len(vs) > 0 {
			out.Set(k, vs[0])
		}
	}
	return out
}

func responseApiError(r *Response) *MediaWikiApiError {
	if r.Error == nil && len(r.Errors) == 0 {
		return nil
	}
	var code, msg string
	var errs []MWError
	if r.Error != nil {
		code = r.Error.Code
		msg = firstNonEmpty(r.Error.Info, r.Error.Text)
		errs = append(errs, *r.Error)
	}
	if len(r.Errors) > 0 {
		if code == "" {
			code = r.Errors[0].Code
		}
		if msg == "" {
			msg = firstNonEmpty(r.Errors[0].Info, r.Errors[0].Text)
		}
		errs = append(errs, r.Errors...)
	}
	if msg == "" {
		msg = "MediaWiki API error"
	}
	return &MediaWikiApiError{
		Code:       code,
		Message:    msg,
		HTTPStatus: r.StatusCode,
		Errors:     errs,
		Response:   r,
	}
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
