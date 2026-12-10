package mwapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

type LoginResult struct {
	Result   string `json:"result"`
	LgUserID int    `json:"lguserid"`
	LgName   string `json:"lgusername"`
	Reason   string `json:"reason,omitempty"`
}

func (c *Client) Login(ctx context.Context, user, pass string) (*LoginResult, error) {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	r, err := c.login(ctx, user, pass)
	if err == nil {
		c.mu.Lock()
		c.assertLoggedIn = c.keepLogin
		c.expectedUser = ""
		if !c.keepLogin {
			c.loginUser, c.loginPass = "", ""
		}
		c.mu.Unlock()
	}
	return r, err
}
func (c *Client) login(ctx context.Context, user, pass string) (*LoginResult, error) {
	retry := c.tokenRetry
	var lastErr error

	for attempt := 0; attempt < retry; attempt++ {
		// Login token is sensitive to session state; avoid reusing cached one.
		c.InvalidateToken(TokenLogin)
		tok, err := c.GetToken(ctx, TokenLogin)
		if err != nil {
			return nil, err
		}

		resp, err := c.do(ctx, http.MethodPost, map[string]any{
			"action":     "login",
			"lgname":     user,
			"lgpassword": pass,
			"lgtoken":    tok,
		}, doOptions{skipRelogin: true, skipAssert: true})
		if err != nil {
			lastErr = err
			if e, ok := IsMediaWikiApiError(err); ok && isTokenErrorCode(e.Code) {
				continue
			}
			return nil, err
		}

		if e := responseApiError(resp); e != nil {
			if isTokenErrorCode(e.Code) {
				lastErr = e
				continue
			}
			return nil, e
		}
		var out struct {
			Login LoginResult `json:"login"`
		}
		if err := json.Unmarshal(resp.Raw, &out); err != nil {
			return nil, err
		}

		switch strings.ToLower(out.Login.Result) {
		case "success":
			c.mu.Lock()
			c.loginUser = user
			c.loginPass = pass
			c.loggedInUser = out.Login.LgName
			c.mu.Unlock()

			// Session changed; invalidate all tokens.
			c.InvalidateAllTokens()
			return &out.Login, nil
		case "needtoken", "wrongtoken":
			lastErr = fmt.Errorf("login token error: %s", out.Login.Result)
			continue
		default:
			if out.Login.Reason != "" {
				return &out.Login, fmt.Errorf("login failed: %s (%s)", out.Login.Result, out.Login.Reason)
			}
			return &out.Login, fmt.Errorf("login failed: %s", out.Login.Result)
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("login retry exhausted")
	}
	return nil, fmt.Errorf("login retry exhausted: %w", lastErr)
}

func (c *Client) Relogin(ctx context.Context) error {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	c.mu.Lock()
	user, pass, expected := c.loginUser, c.loginPass, c.expectedUser
	c.mu.Unlock()
	if user == "" || pass == "" {
		return fmt.Errorf("relogin requested but no stored credentials")
	}
	r, err := c.login(ctx, user, pass)
	if err == nil && expected != "" && r.LgName != expected {
		c.clearSession()
		return fmt.Errorf("MediaWiki relogin does not match the expected user")
	}
	return err
}

func (c *Client) Logout(ctx context.Context) error {
	resp, err := c.PostWithToken(ctx, TokenCSRF, map[string]any{
		"action": "logout",
	}, nil)
	if err != nil {
		return err
	}

	if err := responseApiError(resp); err != nil {
		return err
	}
	c.authMu.Lock()
	c.clearSession()
	c.authMu.Unlock()
	return nil
}
