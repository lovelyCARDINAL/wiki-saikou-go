package mwapi

import (
	"fmt"
	"net/http"
)

// Hooks are synchronous and run per HTTP attempt, in client then request
// order. Returning an error stops that attempt. Hooks must be concurrency
// safe when the client is shared. Do not log credentials from requests.
type Hooks struct {
	// BeforeRequest runs after the request is built and before sending it.
	BeforeRequest func(*http.Request) error
	// AfterRawResponse runs before the SDK reads or parses the body. A hook
	// that replaces Body must close the old body unless the replacement wraps it.
	AfterRawResponse func(*http.Response) error
	// AfterResponse runs after body reading and Action envelope decoding,
	// before the SDK classifies the HTTP or MediaWiki API status.
	AfterResponse func(*Response) error
}

func WithHooks(h Hooks) Option {
	return func(c *Client) { c.hooks = h }
}

func runHooks[T any](v T, stage string, global, local func(T) error) error {
	for _, hook := range []func(T) error{global, local} {
		if hook != nil {
			if err := hook(v); err != nil {
				return fmt.Errorf("MediaWiki %s hook: %w", stage, err)
			}
		}
	}
	return nil
}
