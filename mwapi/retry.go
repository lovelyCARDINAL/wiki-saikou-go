package mwapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// RetryPolicy is opt-in. Attempts includes the initial request. A nil predicate
// never retries general failures; token and session recovery are independent.
type RetryPolicy struct {
	Attempts    int
	ShouldRetry func(error, int) bool
	Delay       func(error, int) time.Duration
	OnRetry     func(error, int)
}

type BackoffOptions struct {
	BaseDelay, MaxDelay, MaxRetryAfter time.Duration
	Jitter                             float64
}

type HTTPError struct {
	StatusCode int
	Header     http.Header
	Cause      error
}

func (e *HTTPError) Error() string { return fmt.Sprintf("MediaWiki HTTP %d", e.StatusCode) }
func (e *HTTPError) Unwrap() error { return e.Cause }

func retryMetadata(err error) (int, http.Header) {
	if e, ok := IsMediaWikiApiError(err); ok {
		if e.Response != nil {
			return e.HTTPStatus, e.Response.Header
		}
		return e.HTTPStatus, nil
	}
	var e *HTTPError
	if errors.As(err, &e) {
		return e.StatusCode, e.Header
	}
	return 0, nil
}

// IsRetryableTransportError is intended for reads. Opting in for a write
// can replay a request whose first response was lost after the server committed.
func IsRetryableTransportError(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		// net/http also wraps its own client timeout as DeadlineExceeded.
		// The retry loop checks the caller's context before attempting again.
		var requestErr *url.Error
		return errors.As(err, &requestErr) && requestErr.Timeout()
	}
	if status, _ := retryMetadata(err); status != 0 {
		return status == 429 || status >= 500
	}
	var n net.Error
	return (errors.As(err, &n) && n.Timeout()) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EPIPE)
}

func ParseRetryAfter(err error, now time.Time, cap time.Duration) (time.Duration, bool) {
	_, h := retryMetadata(err)
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0, false
	}
	if cap < 0 {
		cap = time.Minute
	}
	if seconds, e := strconv.ParseFloat(v, 64); e == nil && seconds >= 0 && !math.IsInf(seconds, 0) {
		return time.Duration(math.Min(float64(cap), seconds*float64(time.Second))), true
	}
	if t, e := http.ParseTime(v); e == nil {
		return min(cap, max(0, t.Sub(now))), true
	}
	return 0, false
}

func CreateRetryDelay(opt BackoffOptions) func(error, int) time.Duration {
	if opt.BaseDelay <= 0 {
		opt.BaseDelay = 100 * time.Millisecond
	}
	if opt.MaxDelay <= 0 {
		opt.MaxDelay = 5 * time.Second
	}
	if opt.MaxRetryAfter <= 0 {
		opt.MaxRetryAfter = time.Minute
	}
	return func(err error, count int) time.Duration {
		if d, ok := ParseRetryAfter(err, time.Now(), opt.MaxRetryAfter); ok {
			return d
		}
		if e, ok := IsMediaWikiApiError(err); ok && isTokenErrorCode(e.Code) {
			return 0
		}
		d := math.Min(float64(opt.MaxDelay), math.Ldexp(float64(opt.BaseDelay), max(0, count)))
		if opt.Jitter > 0 && !math.IsInf(opt.Jitter, 0) {
			d = math.Min(float64(opt.MaxDelay), d*(1+rand.Float64()*opt.Jitter))
		}
		if d >= float64(math.MaxInt64) {
			return time.Duration(math.MaxInt64)
		}
		return time.Duration(d)
	}
}

// Shared work has its own timeout; canceling one caller only stops its wait.
func sharedRequestContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx = context.WithoutCancel(ctx)
	if timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}
	return context.WithCancel(ctx)
}

func waitRetry(ctx context.Context, p RetryPolicy, err error, count int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.OnRetry != nil {
		p.OnRetry(err, count)
	}
	if p.Delay != nil {
		timer := time.NewTimer(max(0, p.Delay(err, count)))
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	return ctx.Err()
}

func executeRetry(ctx context.Context, p RetryPolicy, run func() (*Response, error)) (*Response, error) {
	for i := 0; ; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := run()
		if err == nil || i+1 >= p.Attempts || p.ShouldRetry == nil || !p.ShouldRetry(err, i) {
			return resp, err
		}
		if err := waitRetry(ctx, p, err, i); err != nil {
			return resp, err
		}
	}
}
