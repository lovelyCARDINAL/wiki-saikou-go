package mwapi

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func sameOrigin(a, b *url.URL) bool {
	return a != nil && b != nil && a.User == nil &&
		a.Scheme == b.Scheme && strings.EqualFold(a.Host, b.Host)
}

func requestInScope(req *http.Request, allowed func(*url.URL) bool) bool {
	return allowed(req.URL) && (req.Host == "" || strings.EqualFold(req.Host, req.URL.Host))
}

// Wrap, rather than replace, the caller's redirect policy, without modifying
// their HTTP client. Validate both before and after a custom redirect callback.
func scopedHTTPClient(client *http.Client, allowed func(*url.URL) bool) http.Client {
	hc := *client
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !requestInScope(req, allowed) {
			return fmt.Errorf("MediaWiki redirect leaves the request scope")
		}
		if policy := client.CheckRedirect; policy != nil {
			if err := policy(req, via); err != nil {
				return err
			}
		} else if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 MediaWiki redirects")
		}
		if !requestInScope(req, allowed) {
			return fmt.Errorf("MediaWiki redirect policy changed the request scope")
		}
		return nil
	}
	return hc
}
