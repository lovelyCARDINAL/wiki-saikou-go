package mwapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/sync/singleflight"
)

type PostWithTokenOptions struct {
	Hooks     Hooks
	TokenName string
	Retry     int
	NoCache   bool
	Policy    *RetryPolicy
	Headers   http.Header
}

func (c *Client) InvalidateToken(tokenType TokenType) {
	c.mu.Lock()
	delete(c.tokens, tokenType)
	c.mu.Unlock()
}

func (c *Client) InvalidateAllTokens() {
	c.mu.Lock()
	c.tokens = map[TokenType]string{}
	c.tokenEpoch++
	c.mu.Unlock()
}

func (c *Client) GetToken(ctx context.Context, tokenType TokenType) (string, error) {
	c.mu.Lock()
	if tok := c.tokens[tokenType]; tok != "" {
		c.mu.Unlock()
		return tok, nil
	}
	epoch := c.tokenEpoch
	c.mu.Unlock()

	// Prevent token stampede within a single process.
	ch := c.tokenSF().DoChan(fmt.Sprintf("token:%s:%d", tokenType, epoch), func() (any, error) {
		c.mu.Lock()
		if tok := c.tokens[tokenType]; tok != "" {
			c.mu.Unlock()
			return tok, nil
		}
		c.mu.Unlock()

		resp, err := c.Post(ctx, map[string]any{
			"action": "query",
			"meta":   "tokens",
			"type":   string(tokenType),
		})
		if err != nil {
			return "", err
		}

		if err := responseApiError(resp); err != nil {
			return "", err
		}
		tok, err := extractToken(resp.Raw, tokenType)
		if err != nil {
			return "", err
		}

		c.mu.Lock()
		if epoch != c.tokenEpoch && tokenType == TokenLogin {
			c.mu.Unlock()
			return "", fmt.Errorf("MediaWiki session changed while fetching token")
		}
		if epoch == c.tokenEpoch {
			c.tokens[tokenType] = tok
		}
		c.mu.Unlock()
		return tok, nil
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case result := <-ch:
		if result.Err != nil {
			return "", result.Err
		}
		return result.Val.(string), nil
	}
}

func (c *Client) PostWithToken(ctx context.Context, tokenType TokenType, p any, opt *PostWithTokenOptions) (*Response, error) {
	tokenName := "token"
	retry := c.tokenRetry
	noCache := false
	policy := c.retryPolicy
	var headers http.Header
	var hooks Hooks
	if policy.Attempts > 0 {
		retry = policy.Attempts
	}
	if opt != nil {
		headers = opt.Headers
		hooks = opt.Hooks
		if opt.Policy != nil {
			policy = *opt.Policy
			if policy.Attempts > 0 {
				retry = policy.Attempts
			}
		}
		if opt.TokenName != "" {
			tokenName = opt.TokenName
		}
		if opt.Retry > 0 {
			retry = opt.Retry
		}
		if opt.NoCache {
			noCache = true
		}
	}

	np, err := normalizeParams(p)
	if err != nil {
		return nil, err
	}
	if len(np.Files) > 0 {
		np, err = snapshotFiles(np)
		if err != nil {
			return nil, err
		}
	}
	var lastErr error
	var resp *Response
	for attempt := 0; attempt < retry; attempt++ {
		if err := ctx.Err(); err != nil {
			return resp, err
		}
		if noCache {
			c.InvalidateToken(tokenType)
		}
		tok, err := c.GetToken(ctx, tokenType)
		if err == nil {
			p2 := map[string]any{}
			for k, v := range np.Values {
				p2[k] = v
			}
			for k := range np.explicit {
				if _, ok := p2[k]; !ok {
					p2[k] = nil
				}
			}
			for _, f := range np.replay().Files {
				p2[f.Field] = f.File
			}
			for _, key := range []string{"action", "format", "formatversion", "errorformat"} {
				if !np.explicit[key] {
					delete(p2, key)
				}
			}
			p2[tokenName] = tok
			// The outer token loop owns retry accounting.
			resp, err = c.do(ctx, http.MethodPost, p2, doOptions{headers: headers, hooks: hooks})
			if err == nil {
				if code := responseErrorCode(resp); isTokenErrorCode(code) {
					err = responseApiError(resp)
				}
			}
		}
		if err == nil {
			return resp, nil
		}
		lastErr = err
		tokenErr, isAPI := IsMediaWikiApiError(err)
		isBadToken := isAPI && isTokenErrorCode(tokenErr.Code)
		if isBadToken {
			c.InvalidateToken(tokenType)
		}
		if !isBadToken && (policy.ShouldRetry == nil || !policy.ShouldRetry(err, attempt)) {
			return resp, err
		}
		if attempt+1 < retry {
			if err := waitRetry(ctx, policy, err, attempt); err != nil {
				return resp, err
			}
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("token retry exhausted")
	}
	return resp, fmt.Errorf("token retry exhausted: %w", lastErr)
}

func responseErrorCode(resp *Response) string {
	if resp == nil {
		return ""
	}
	if resp.Error != nil {
		return resp.Error.Code
	}
	if len(resp.Errors) > 0 {
		return resp.Errors[0].Code
	}
	return ""
}

func extractToken(raw json.RawMessage, tokenType TokenType) (string, error) {
	var r struct {
		Query struct {
			Tokens map[string]string `json:"tokens"`
		} `json:"query"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return "", err
	}

	key := strings.ToLower(string(tokenType)) + "token"
	tok := r.Query.Tokens[key]
	if tok == "" {
		return "", fmt.Errorf("missing %s token", tokenType)
	}
	return tok, nil
}

func (c *Client) tokenSF() *singleflight.Group {
	// singleflight.Group has no internal state that needs init; keep it in Client without pointer.
	c.mu.Lock()
	defer c.mu.Unlock()
	if c._sf == nil {
		c._sf = &singleflight.Group{}
	}
	return c._sf
}

// FetchTokens queries one or more token types and returns only the requested values.
func (c *Client) FetchTokens(ctx context.Context, types ...TokenType) (map[TokenType]string, error) {
	out := make(map[TokenType]string)
	if len(types) == 0 {
		return out, nil
	}
	params := url.Values{"action": {"query"}, "meta": {"tokens"}}
	for _, t := range types {
		params.Add("type", string(t))
	}
	resp, err := c.Get(ctx, params)
	if err != nil {
		return nil, err
	}
	if err := responseApiError(resp); err != nil {
		return nil, err
	}
	for _, t := range types {
		value, err := extractToken(resp.Raw, t)
		if err != nil {
			return nil, err
		}
		out[t] = value
	}
	return out, nil
}
