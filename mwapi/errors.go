package mwapi

import (
	"errors"
	"fmt"
	"strings"
)

// ErrSessionChanged means a request outlived its login session or endpoint.
var ErrSessionChanged = errors.New("MediaWiki session changed during request")

type MediaWikiApiError struct {
	Code       string
	Message    string
	HTTPStatus int
	Errors     []MWError
	Response   *Response
}

func (e *MediaWikiApiError) Error() string {
	if e.Code == "" {
		return e.Message
	}
	if e.Message == "" {
		return e.Code
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func IsMediaWikiApiError(err error) (*MediaWikiApiError, bool) {
	var e *MediaWikiApiError
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

func isTokenErrorCode(code string) bool {
	switch strings.ToLower(code) {
	case "badtoken", "notoken", "needtoken", "wrongtoken":
		return true
	default:
		return false
	}
}

func isAssertUserFailedCode(code string) bool {
	switch strings.ToLower(code) {
	case "assertuserfailed", "assertnameduserfailed":
		return true
	default:
		return false
	}
}

func (e *MediaWikiApiError) hasCode(match func(string) bool) bool {
	for _, item := range e.Errors {
		if match(item.Code) {
			return true
		}
	}
	return match(e.Code)
}
