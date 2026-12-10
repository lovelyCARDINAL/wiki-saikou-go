package mwapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// RESTClient is a standalone client for MediaWiki's rest.php endpoint.
// RESTResponseType controls optional decoding without discarding the raw body.
type RESTResponseType string

const (
	RESTAuto  RESTResponseType = "auto"
	RESTJSON  RESTResponseType = "json"
	RESTText  RESTResponseType = "text"
	RESTBytes RESTResponseType = "bytes"
)

type RESTClient struct {
	responseType     RESTResponseType
	maxResponseBytes int64
	hooks            Hooks
	endpoint         *url.URL
	hc               *http.Client
	headers          http.Header
	retry            RetryPolicy
	userAgent        string
}
type RESTConfig struct {
	ResponseType RESTResponseType
	// MaxResponseBytes defaults to 32 MiB; a pointer to zero disables it.
	MaxResponseBytes *int64
	Hooks            Hooks
	BaseURL          string
	HTTPClient       *http.Client
	Headers          http.Header
	Retry            RetryPolicy
	UserAgent        string
}
type RESTRequestOptions struct {
	ResponseType RESTResponseType
	Hooks        Hooks
	PathParams   map[string]string
	Query        url.Values
	Headers      http.Header
	Retry        *RetryPolicy
}

func NewRESTClient(cfg RESTConfig) (*RESTClient, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return nil, fmt.Errorf("invalid MediaWiki REST endpoint")
	}
	u.RawQuery, u.Fragment, u.RawFragment = "", "", ""
	u.ForceQuery = false
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
		if u.RawPath != "" {
			u.RawPath += "/"
		}
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	ua := cfg.UserAgent
	if ua == "" {
		ua = "mwapi-go/0.1"
	}
	limit := int64(32 << 20)
	if cfg.MaxResponseBytes != nil {
		if *cfg.MaxResponseBytes < 0 {
			return nil, fmt.Errorf("negative REST response limit")
		}
		limit = *cfg.MaxResponseBytes
	}
	return &RESTClient{responseType: cfg.ResponseType, maxResponseBytes: limit, hooks: cfg.Hooks, endpoint: u, hc: hc, headers: cfg.Headers.Clone(), retry: cfg.Retry, userAgent: ua}, nil
}

var placeholder = regexp.MustCompile(`\{([^{}]+)\}`)

func (c *RESTClient) Request(ctx context.Context, method, path string, body any, opt *RESTRequestOptions) (*Response, error) {
	if opt == nil {
		opt = &RESTRequestOptions{}
	}
	var missing string
	path = placeholder.ReplaceAllStringFunc(path, func(match string) string {
		key := match[1 : len(match)-1]
		if value, ok := opt.PathParams[key]; ok && value != "." && value != ".." {
			return encodeURIComponent(value)
		}
		missing = key
		return ""
	})
	if missing != "" {
		return nil, fmt.Errorf("missing or invalid REST path parameter %q", missing)
	}
	if strings.HasPrefix(path, "//") {
		return nil, fmt.Errorf("protocol-relative REST URL is not supported")
	}
	ref, err := url.Parse(strings.TrimPrefix(path, "/"))
	if err != nil || ref.User != nil || (ref.Scheme != "" && ref.Scheme != "http" && ref.Scheme != "https") {
		return nil, fmt.Errorf("invalid REST request URL")
	}
	target := c.endpoint.ResolveReference(ref)
	if !c.inScope(target) {
		return nil, fmt.Errorf("REST request leaves the configured endpoint")
	}
	q := target.Query()
	for k, v := range opt.Query {
		q[k] = append([]string(nil), v...)
	}
	target.RawQuery = q.Encode()
	var data []byte
	var contentType string
	switch b := body.(type) {
	case nil:
	case []byte:
		data = b
		contentType = "application/octet-stream"
	case string:
		data = []byte(b)
		contentType = "text/plain; charset=utf-8"
	case url.Values:
		data = []byte(b.Encode())
		contentType = "application/x-www-form-urlencoded"
	case io.Reader:
		data, err = io.ReadAll(b)
		contentType = "application/octet-stream"
	default:
		data, err = json.Marshal(body)
		contentType = "application/json"
	}
	if err != nil {
		return nil, fmt.Errorf("encode REST request body: %w", err)
	}
	policy := c.retry
	if opt.Retry != nil {
		policy = *opt.Retry
	}
	return executeRetry(ctx, policy, func() (*Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", c.userAgent)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for _, headers := range []http.Header{c.headers, opt.Headers} {
			for k, v := range headers {
				req.Header[http.CanonicalHeaderKey(k)] = append([]string(nil), v...)
			}
		}
		if err := runHooks(req, "before request", c.hooks.BeforeRequest, opt.Hooks.BeforeRequest); err != nil {
			return nil, err
		}
		if !requestInScope(req, c.inScope) {
			return nil, fmt.Errorf("REST request hook changed the endpoint scope")
		}
		hc := scopedHTTPClient(c.hc, c.inScope)
		raw, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() {
			if raw.Body != nil {
				raw.Body.Close()
			}
		}()
		if err := runHooks(raw, "after raw response", c.hooks.AfterRawResponse, opt.Hooks.AfterRawResponse); err != nil {
			return nil, err
		}
		if raw.Body == nil {
			raw.Body = http.NoBody
		}
		payload, err := readResponseBody(raw.Body, c.maxResponseBytes)
		if err != nil {
			return nil, fmt.Errorf("read MediaWiki REST response: %w", err)
		}
		res := &Response{StatusCode: raw.StatusCode, Header: raw.Header.Clone(), Raw: payload}
		mode := opt.ResponseType
		if mode == "" {
			mode = c.responseType
		}
		var decodeErr error
		if mode != "" {
			decodeErr = decodeREST(res, mode)
		}

		if err := runHooks(res, "after response", c.hooks.AfterResponse, opt.Hooks.AfterResponse); err != nil {
			return res, err
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			return res, &HTTPError{StatusCode: res.StatusCode, Header: res.Header, Cause: decodeErr}
		}
		return res, decodeErr
	})
}
func (c *RESTClient) inScope(u *url.URL) bool {
	if !sameOrigin(u, c.endpoint) || !strings.HasPrefix(u.EscapedPath(), c.endpoint.EscapedPath()) {
		return false
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." || strings.ContainsRune(segment, '\\') {
			return false
		}
	}
	return true
}

func decodeREST(r *Response, mode RESTResponseType) error {
	if mode == RESTAuto {
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		switch {
		case media == "application/json" || strings.HasSuffix(media, "+json"):
			mode = RESTJSON
		case strings.HasPrefix(media, "text/"):
			mode = RESTText
		default:
			mode = RESTBytes
		}
	}
	switch mode {
	case RESTJSON:
		if len(r.Raw) == 0 {
			return nil
		}
		decoder := json.NewDecoder(bytes.NewReader(r.Raw))
		decoder.UseNumber()
		if !json.Valid(r.Raw) {
			return fmt.Errorf("invalid MediaWiki REST JSON response")
		}
		return decoder.Decode(&r.Data)
	case RESTText:
		r.Data = r.Text()
	case RESTBytes:
		r.Data = r.Bytes()
	default:
		return fmt.Errorf("unknown REST response type %q", mode)
	}
	return nil
}

func encodeURIComponent(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.ContainsRune("-_.!~*'()", rune(c)) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}
func (c *RESTClient) Get(ctx context.Context, path string, opt *RESTRequestOptions) (*Response, error) {
	return c.Request(ctx, http.MethodGet, path, nil, opt)
}
func (c *RESTClient) Delete(ctx context.Context, path string, opt *RESTRequestOptions) (*Response, error) {
	return c.Request(ctx, http.MethodDelete, path, nil, opt)
}
func (c *RESTClient) Post(ctx context.Context, path string, body any, opt *RESTRequestOptions) (*Response, error) {
	return c.Request(ctx, http.MethodPost, path, body, opt)
}
func (c *RESTClient) Put(ctx context.Context, path string, body any, opt *RESTRequestOptions) (*Response, error) {
	return c.Request(ctx, http.MethodPut, path, body, opt)
}
func (c *RESTClient) Patch(ctx context.Context, path string, body any, opt *RESTRequestOptions) (*Response, error) {
	return c.Request(ctx, http.MethodPatch, path, body, opt)
}
