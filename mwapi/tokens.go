package mwapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/sync/singleflight"
)

type PostWithTokenOptions struct {
	Hooks     Hooks
	TokenName string
	// Retry limits token attempts, including the initial attempt. Policy
	// controls ordinary retries independently.
	Retry   int
	NoCache bool
	Policy  *RetryPolicy
	Headers http.Header
}

func (c *Client) InvalidateToken(tokenType TokenType) {
	c.mu.Lock()
	c.invalidateTokenLocked(tokenType)
	c.mu.Unlock()
}

func (c *Client) invalidateTokenLocked(t TokenType) {
	if c.tokenRevision == nil {
		c.tokenRevision = make(map[TokenType]uint64)
	}
	c.tokenRevision[t]++
	if c.tokenInvalidation == nil {
		c.tokenInvalidation = make(map[TokenType]uint64)
	}
	c.tokenInvalidation[t]++
	delete(c.tokens, t)
}

func (c *Client) InvalidateAllTokens() {
	c.mu.Lock()
	c.tokens = make(map[TokenType]string)
	c.tokenEpoch++
	c.mu.Unlock()
}

func (c *Client) GetToken(ctx context.Context, tokenType TokenType) (string, error) {
	return c.getToken(ctx, tokenType, false)
}

// GetFreshToken bypasses cached tokens and shares concurrent forced refreshes.
func (c *Client) GetFreshToken(ctx context.Context, tokenType TokenType) (string, error) {
	return c.getToken(ctx, tokenType, true)
}

func (c *Client) getToken(ctx context.Context, t TokenType, force bool) (string, error) {
	c.mu.Lock()
	session := c.sessionEpoch
	c.mu.Unlock()
	return c.getTokenInSession(ctx, t, force, false, session)
}

func (c *Client) getTokenInSession(ctx context.Context, t TokenType, force, skipAssert bool, session uint64) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	c.mu.Lock()
	if session != c.sessionEpoch {
		c.mu.Unlock()
		return "", ErrSessionChanged
	}
	if tok := c.tokens[t]; !force && tok != "" {
		c.mu.Unlock()
		return tok, nil
	}
	epoch, revision, invalidation := c.tokenEpoch, c.tokenRevision[t], c.tokenInvalidation[t]
	c.mu.Unlock()

	key := fmt.Sprintf("token:%s:%d:%d", t, epoch, revision)
	if force {
		key = fmt.Sprintf("refresh:%s:%d:%d", t, epoch, invalidation)
	}
	if skipAssert {
		key += ":noassert"
	}
	ch := c.tokenSF().DoChan(key, func() (any, error) {
		c.mu.Lock()
		if c.tokenEpoch != epoch {
			c.mu.Unlock()
			return "", fmt.Errorf("MediaWiki session changed while fetching token")
		}
		if force {
			if c.tokenInvalidation[t] != invalidation {
				c.mu.Unlock()
				return "", fmt.Errorf("MediaWiki token was invalidated before refresh")
			}
			if c.tokenRevision == nil {
				c.tokenRevision = make(map[TokenType]uint64)
			}
			c.tokenRevision[t]++
			delete(c.tokens, t)
			revision = c.tokenRevision[t]
		} else if tok := c.tokens[t]; tok != "" {
			c.mu.Unlock()
			return tok, nil
		}
		c.mu.Unlock()

		shared, cancel := sharedRequestContext(ctx, c.hc.Timeout)
		defer cancel()
		resp, err := c.do(shared, http.MethodPost, map[string]any{"action": "query", "meta": "tokens", "type": string(t)}, doOptions{session: &session, skipAssert: skipAssert, skipRelogin: skipAssert})
		if err != nil {
			return "", err
		}
		return c.storeTokenResponse(resp, revision, t)
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case result := <-ch:
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if result.Err != nil {
			return "", result.Err
		}
		return result.Val.(string), nil
	}
}

func (c *Client) storeTokenResponse(resp *Response, revision uint64, t TokenType) (string, error) {
	if err := responseApiError(resp); err != nil {
		return "", err
	}
	token, err := extractToken(resp.Raw, t)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if resp.tokenEpoch != c.tokenEpoch || revision != c.tokenRevision[t] {
		return "", fmt.Errorf("MediaWiki token was invalidated while being fetched")
	}
	c.tokens[t] = token
	return token, nil
}

func (c *Client) PostWithToken(ctx context.Context, tokenType TokenType, p any, opt *PostWithTokenOptions) (*Response, error) {
	return c.postWithToken(ctx, tokenType, p, opt, false)
}

func (c *Client) postWithToken(ctx context.Context, tokenType TokenType, p any, opt *PostWithTokenOptions, skipAssert bool) (*Response, error) {
	c.mu.Lock()
	session := c.sessionEpoch
	c.mu.Unlock()
	tokenName := "token"
	tokenAttempts := c.tokenRetry
	noCache := false
	policy := c.retryPolicy
	var headers http.Header
	var hooks Hooks
	if opt != nil {
		headers = opt.Headers
		hooks = opt.Hooks
		if opt.Policy != nil {
			policy = *opt.Policy
		}
		if opt.TokenName != "" {
			tokenName = opt.TokenName
		}
		if opt.Retry > 0 {
			tokenAttempts = opt.Retry
		}
		if opt.NoCache {
			noCache = true
		}
	}

	np, err := normalizeActionParams(p, c.nodeForm)
	if err != nil {
		return nil, err
	}
	if len(np.Files) > 0 {
		np, err = snapshotFiles(np)
		if err != nil {
			return nil, err
		}
	}
	budget := tokenRetryBudget{tokenAttempts: tokenAttempts, policy: policy}
	var resp *Response
	for {
		if err := ctx.Err(); err != nil {
			return resp, err
		}
		tok, err := c.getTokenInSession(ctx, tokenType, noCache, skipAssert, session)
		if err == nil {
			p2 := np.replay()
			p2.Values = cloneValues(np.Values)
			p2.Values.Set(tokenName, tok)
			p2.explicit = make(map[string]bool, len(np.explicit)+1)
			for k, v := range np.explicit {
				p2.explicit[k] = v
			}
			p2.explicit[tokenName] = true
			// The token loop owns retry accounting, and never sends a token
			// to a session or endpoint other than the one that supplied it.
			resp, err = c.do(ctx, http.MethodPost, p2, doOptions{headers: headers, hooks: hooks, session: &session, skipAssert: skipAssert, skipRelogin: skipAssert})
			if err == nil && resp != nil {
				if e := responseApiError(resp); e != nil && e.hasCode(isTokenErrorCode) {
					err = e
				}
			}
		}
		if err == nil {
			return resp, nil
		}
		if errors.Is(err, ErrSessionChanged) {
			return resp, err
		}
		tokenErr, isAPI := IsMediaWikiApiError(err)
		isBadToken := isAPI && tokenErr.hasCode(isTokenErrorCode)
		if isBadToken {
			c.mu.Lock()
			if c.sessionEpoch == session && c.tokens[tokenType] == tok {
				c.invalidateTokenLocked(tokenType)
			}
			c.mu.Unlock()
		}
		next, retry := budget.next(err, isBadToken)
		if !retry {
			if isBadToken {
				return resp, fmt.Errorf("token retry exhausted: %w", err)
			}
			return resp, err
		}
		if err := waitRetry(ctx, policy, err, next); err != nil {
			return resp, err
		}
	}
}

// The initial request is shared; token recovery and regular retry can each
// spend their own bounded number of additional attempts across the operation.
type tokenRetryBudget struct {
	tokenAttempts                int
	policy                       RetryPolicy
	tokenRetries, regularRetries int
}

func (b *tokenRetryBudget) next(err error, badToken bool) (int, bool) {
	if badToken {
		n := b.tokenRetries
		if n+1 >= b.tokenAttempts {
			return n, false
		}
		b.tokenRetries++
		return n, true
	}
	n := b.regularRetries
	if n+1 >= b.policy.Attempts || b.policy.ShouldRetry == nil || !b.policy.ShouldRetry(err, n) {
		return n, false
	}
	b.regularRetries++
	return n, true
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
	c.mu.Lock()
	revisions := make(map[TokenType]uint64, len(types))
	for _, t := range types {
		revisions[t] = c.tokenRevision[t]
	}
	c.mu.Unlock()
	values := make([]string, 0, len(types))
	for _, t := range types {
		values = append(values, string(t))
	}
	params := url.Values{"action": {"query"}, "meta": {"tokens"}, "type": {strings.Join(values, "|")}}
	resp, err := c.Get(ctx, params)
	if err != nil {
		return nil, err
	}
	if err := responseApiError(resp); err != nil {
		return nil, err
	}
	for _, t := range types {
		value, err := c.storeTokenResponse(resp, revisions[t], t)
		if err != nil {
			return nil, err
		}
		out[t] = value
	}
	return out, nil
}
