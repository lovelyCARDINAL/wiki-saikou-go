package mwapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// CookieRecord is the Fexios 6 CookieJar JSON record used by wiki-saikou 7.8.1.
type CookieRecord struct {
	Name      string     `json:"name"`
	Value     string     `json:"value"`
	Domain    string     `json:"domain,omitempty"`
	Path      string     `json:"path,omitempty"`
	Expires   *time.Time `json:"expires,omitempty"`
	MaxAge    *int       `json:"maxAge,omitempty"`
	Secure    bool       `json:"secure,omitempty"`
	HTTPOnly  bool       `json:"httpOnly,omitempty"`
	SameSite  string     `json:"sameSite,omitempty"`
	CreatedAt *time.Time `json:"_createdAt,omitempty"`
	HostOnly  *bool      `json:"_hostOnly,omitempty"`
}
type cookieKey struct{ domain, path, name string }
type managedJar struct {
	mu      sync.Mutex
	native  *cookiejar.Jar
	records map[cookieKey]CookieRecord
}

func newManagedJar() *managedJar {
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	return &managedJar{native: jar, records: make(map[cookieKey]CookieRecord)}
}
func (j *managedJar) Cookies(u *url.URL) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.native.Cookies(u)
}
func (j *managedJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	for _, c := range cookies {
		if c == nil {
			continue
		}
		domain, hostOnly, ok := cookieScope(u.Hostname(), c.Domain)
		if !ok {
			continue
		}
		path := c.Path
		if !strings.HasPrefix(path, "/") {
			path = defaultCookiePath(u.Path)
		}
		key := cookieKey{domain, path, c.Name}
		r := CookieRecord{Name: c.Name, Value: c.Value, Domain: domain, Path: path, Secure: c.Secure, HTTPOnly: c.HttpOnly, SameSite: sameSiteName(c.SameSite), HostOnly: &hostOnly}
		if c.MaxAge > 0 {
			age := c.MaxAge
			r.MaxAge = &age
			r.CreatedAt = &now
			expiration := addCookieAge(now, age)
			r.Expires = &expiration
		} else if !c.Expires.IsZero() {
			expiration := c.Expires
			r.Expires = &expiration
		}
		if c.MaxAge < 0 || !cookieLive(r, now) {
			delete(j.records, key)
		} else {
			j.records[key] = r
		}
		j.native.SetCookies(u, []*http.Cookie{c})
	}
}

// cookieScope mirrors net/http/cookiejar's domain choice for ASCII DNS
// names and IPs. The native jar remains responsible for sending cookies.
func cookieScope(host, domain string) (string, bool, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	domain = strings.ToLower(strings.TrimPrefix(domain, "."))
	if host == "" {
		return "", false, false
	}
	if domain == "" {
		return host, true, true
	}
	if net.ParseIP(host) != nil {
		return host, true, domain == host
	}
	if domain != host && !strings.HasSuffix(host, "."+domain) {
		return "", false, false
	}
	if domain == "" || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", false, false
	}
	for _, b := range domain {
		if b > 127 {
			return "", false, false
		}
	}
	suffix := publicsuffix.List.PublicSuffix(domain)
	if suffix == domain {
		return host, true, host == domain
	}
	return domain, false, true
}
func defaultCookiePath(path string) string {
	if !strings.HasPrefix(path, "/") {
		return "/"
	}
	if i := strings.LastIndexByte(path, '/'); i > 0 {
		return path[:i]
	}
	return "/"
}
func sameSiteName(s http.SameSite) string {
	switch s {
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteNoneMode:
		return "None"
	}
	return ""
}
func sameSiteMode(s string) http.SameSite {
	switch strings.ToLower(s) {
	case "strict":
		return http.SameSiteStrictMode
	case "lax":
		return http.SameSiteLaxMode
	case "none":
		return http.SameSiteNoneMode
	}
	return http.SameSiteDefaultMode
}
func addCookieAge(at time.Time, sec int) time.Time {
	// Bound before converting to a duration to avoid overflow with imported input.
	const safeSeconds = 1<<32 - 1
	return at.Add(time.Duration(max(-int64(safeSeconds), min(int64(sec), int64(safeSeconds)))) * time.Second)
}
func cookieLive(r CookieRecord, now time.Time) bool {
	if r.Expires != nil {
		return r.Expires.After(now)
	}
	if r.MaxAge != nil && r.CreatedAt != nil {
		return addCookieAge(*r.CreatedAt, *r.MaxAge).After(now)
	}
	return true
}
func (j *managedJar) snapshot() []CookieRecord {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	out := make([]CookieRecord, 0, len(j.records))
	for k, r := range j.records {
		if !cookieLive(r, now) {
			delete(j.records, k)
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, k int) bool {
		a, b := out[i], out[k]
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Name < b.Name
	})
	return out
}

func stageCookies(base *url.URL, data []byte, cookies []*http.Cookie, header string) (*managedJar, bool, error) {
	provided := len(data) > 0 || len(cookies) > 0 || header != ""
	jar := newManagedJar()
	if len(data) > 0 {
		var raw []json.RawMessage
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) == 0 || trimmed[0] != '[' || json.Unmarshal(trimmed, &raw) != nil {
			return nil, false, fmt.Errorf("invalid serialized MediaWiki cookies")
		}
		for _, item := range raw {
			var keys map[string]json.RawMessage
			if json.Unmarshal(item, &keys) != nil || keys == nil {
				return nil, false, fmt.Errorf("invalid serialized MediaWiki cookie")
			}
			if _, ok := keys["Name"]; ok {
				var c http.Cookie
				if json.Unmarshal(item, &c) != nil || c.Valid() != nil {
					return nil, false, fmt.Errorf("invalid serialized Go cookie")
				}
				jar.SetCookies(base, []*http.Cookie{&c})
			} else {
				var r CookieRecord
				if json.Unmarshal(item, &r) != nil || r.Name == "" {
					return nil, false, fmt.Errorf("invalid serialized Fexios cookie")
				}
				if err := jar.importRecord(base, r); err != nil {
					return nil, false, err
				}
			}
		}
	}
	for _, c := range cookies {
		if c == nil || c.Valid() != nil {
			return nil, false, fmt.Errorf("invalid MediaWiki cookie")
		}
	}
	jar.SetCookies(base, cookies)
	if header != "" {
		header = strings.TrimSpace(header)
		if len(header) >= 7 && strings.EqualFold(header[:7], "Cookie:") {
			header = strings.TrimSpace(header[7:])
		}
		req := &http.Request{Header: http.Header{"Cookie": []string{header}}}
		parsed := req.Cookies()
		if len(parsed) == 0 {
			return nil, false, fmt.Errorf("invalid MediaWiki cookie header")
		}
		for _, c := range parsed {
			c.Path = "/"
		}
		jar.SetCookies(base, parsed)
	}
	return jar, provided, nil
}
func (j *managedJar) importRecord(base *url.URL, r CookieRecord) error {
	now := time.Now()
	if r.MaxAge != nil && r.CreatedAt == nil {
		r.CreatedAt = &now
	}
	if !cookieLive(r, now) {
		return nil
	}
	domain := strings.ToLower(strings.TrimPrefix(r.Domain, "."))
	hostOnly := r.Domain == "" || r.HostOnly != nil && *r.HostOnly
	if domain == "" {
		domain = base.Hostname()
	}
	// Serialized jars may contain several wiki or identity-provider domains.
	// Restore each one on its recorded host; never assign it to the API host.
	if strings.ContainsAny(domain, "/\\@?# []\t\r\n") || strings.Contains(domain, ":") && net.ParseIP(domain) == nil {
		return fmt.Errorf("invalid serialized MediaWiki cookie scope")
	}
	dom, isHost, ok := cookieScope(domain, domain)
	if !ok {
		return fmt.Errorf("invalid serialized MediaWiki cookie scope")
	}
	hostOnly = hostOnly || isHost
	path := r.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("invalid serialized MediaWiki cookie path")
	}
	r.Domain, r.Path, r.HostOnly = dom, path, &hostOnly
	host := domain
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	u := &url.URL{Scheme: "https", Host: host, Path: "/"}
	c := &http.Cookie{Name: r.Name, Value: r.Value, Path: path, Secure: r.Secure, HttpOnly: r.HTTPOnly, SameSite: sameSiteMode(r.SameSite)}
	if !hostOnly {
		c.Domain = dom
	}
	if r.Expires != nil {
		c.Expires = *r.Expires
	} else if r.MaxAge != nil && r.CreatedAt != nil {
		c.Expires = addCookieAge(*r.CreatedAt, *r.MaxAge)
	}
	if c.Valid() != nil {
		return fmt.Errorf("invalid serialized MediaWiki cookie")
	}
	j.native.SetCookies(u, []*http.Cookie{c})
	j.records[cookieKey{dom, path, r.Name}] = r
	return nil
}
