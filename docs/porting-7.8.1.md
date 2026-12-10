# Porting from wiki-saikou 7.8.1

The behavior reference is
[TypeScript 7.8.1](https://github.com/moegirlwiki/wiki-saikou/tree/0ca983ef2b06e0c6ca5f8eefa7022bb048cf6660).
This is a native Go port, not a JavaScript-compatible package.

| TypeScript behavior | Go API / behavior |
| --- | --- |
| Action GET / POST and MediaWiki parameter normalization | `Client.Get`, `Client.Post`, `WithDefaultParams`; maps, `url.Values`, structs and multipart files |
| Request options and cancellation | `GetWithOptions` / `PostWithOptions`, per-request headers and `context.Context` |
| Token lookup, caching, invalidation, POST with token | `GetToken`, `FetchTokens`, `InvalidateToken`, `InvalidateAllTokens`, `PostWithToken`; body replay, bounded token recovery |
| Retry filter, notification and backoff | `RetryPolicy`, `CreateRetryDelay`, `ParseRetryAfter`, `IsRetryableTransportError`; general retries opt in |
| API vs HTTP vs transport errors | `WithThrowOnApiError`, `MediaWikiApiError`, `HTTPError`, normal Go errors; status, headers and raw body remain inspectable |
| Bot password or imported cookie, verification, expected user and relogin | `LoginWithOptions`, `WithReloginRetry`, `CookieJar`, `ExportCookies`, `WithCookiesChange` |
| Browser `clientLogin` | `ClientLogin` and explicit return URL; only the single-step PASS flow |
| Browser automatic endpoint and cross-origin request defaults | Explicit endpoint, optional `WithOrigin`, standard Go headers and cookies. There is no browser runtime or CORS enforcement. |
| Standalone REST client | `NewRESTClient`, `Request` and verb helpers; URL path placeholders, query, JSON/form/raw bodies and per-request retries |

For example, opt in to retries for a **read** without changing the policy for edits:

```go
policy := mwapi.RetryPolicy{
    Attempts: 4,
    ShouldRetry: func(err error, _ int) bool {
        apiErr, ok := mwapi.IsMediaWikiApiError(err)
        return mwapi.IsRetryableTransportError(err) || (ok && apiErr.Code == "maxlag")
    },
    Delay: mwapi.CreateRetryDelay(mwapi.BackoffOptions{}),
}

client, err := mwapi.NewClient(endpoint, mwapi.WithThrowOnApiError(true))
if err != nil {
    return err
}
response, err := client.GetWithOptions(ctx, map[string]any{
    "list": "categorymembers", "cmtitle": "Category:Example", "maxlag": 5,
}, &mwapi.RequestOptions{Retry: &policy})
```

`Attempts` includes the initial request. Do not use a generic network retry policy
for writes unless you can establish that replay is safe. A lost response does not
prove that an edit was not saved. Expired-token and login-assertion recovery are
separate from a generic transport retry.

HTTP failures (including HTML from a gateway) return an error even when
`WithThrowOnApiError` is off. For successful HTTP responses, MediaWiki API errors
are returned as Go errors only when the option is on, except recovery and login
paths which must interpret the Action API response. REST does not apply Action API
error-envelope rules. Use `Into` for JSON and `Text` / `Bytes` for other bodies.

Cookie input accepts a Fexios 6 `CookieJar.toJSON()` array, older Go cookie JSON,
Go cookie records, or a raw Cookie header. The default jar exports Fexios JSON
from `ExportCookies`, preserving domains, paths, host-only flags, expiry,
Secure, HttpOnly and SameSite metadata. Expired entries are not revived. Go
does not enforce browser SameSite rules. A caller-provided `http.CookieJar`
only exposes cookies for the endpoint, not its complete storage; that custom
jar's exports cannot recover metadata the interface does not expose. Store all
exports securely as session credentials.

Configure native Go hooks with `WithHooks` (Action API) or `RESTConfig.Hooks`,
or use `Hooks` in the applicable request options. Each attempt calls the
client hooks first, then the per-request hooks for each stage:
`BeforeRequest` (prepared HTTP request), `AfterRawResponse` (before body
decoding), and `AfterResponse` (before status/envelope classification).
A hook can mutate the input or return an error to stop that attempt. Use a
client-level hook if it should also see internal token and authentication
requests. Go contexts, HTTP middleware and transports cover Go-native
initialization and wire-level behavior; Fexios' JavaScript object and runtime
hook registry are not copied.

## Node parity and Go defaults

- Authentication uses a separate cookie jar until it succeeds; the active
  cookies and identity assertion then change together. Rejected or transient
  failures (such as `maxlag`) leave the active session unchanged. Expired,
  anonymous or wrong-user cookies can fall back to credentials on a fresh jar.
  If a Wiki gateway requires a Cookie before credential login, configure
  `WithLoginBootstrapCookies(&http.Cookie{Name: "gateway", Value: value})`.
  Credential login, `ClientLogin`, and relogin use these explicit Cookies
  at the original Action endpoint; they never copy the active Cookie Jar.
  Supply site-access Cookies only, not old account Cookies. Imported-cookie
  verification still uses the Cookies provided in `LoginOptions`.
  `Logout` always drops local credentials and cookies; unlike the Node SDK,
  Go also returns any server error.
- Automatic relogin is shared across concurrent callers and can be waited
  on with independently cancellable contexts. `LoginOptions` supports extra
  login parameters, login retry policy, token cache behavior and the per-login
  relogin limit. `LoginResult.Reason` handles string and object reasons.
- `SetBaseURL` accepts an absolute HTTP(S) Action endpoint, including rewritten
  paths, and resets the site session. Prefer a separate client for simultaneous
  work on different wikis. An old request cannot populate the new session.
- `WithNodeFormEncoding()` selects multipart for Action POST and preserves the
  repeated fields of a `url.Values` body. The default Go form encoding is
  unchanged. `RESTConfig.ResponseType = RESTAuto` enables content-type-based
  decoding into `Response.Data`; raw bytes remain available in every mode.
- The default Go HTTP client still uses a 30-second timeout and responses are
  limited to 32 MiB. Use `WithTimeout(0)` (or an explicit REST HTTP client) and
  set `WithMaxResponseBytes(0)` or the REST response size option to zero if you
  need the corresponding unbounded behavior.


Action and REST redirects stay in the configured origin; REST requests also stay
under their configured base path. Default Action headers belong to the original
origin; after a site change, set any new site's headers explicitly per request.
Cookie notifications are serialized without holding the authentication gate.
Explicit zero HTTP timeout also leaves shared token and relogin work unbounded;
canceling one waiter does not cancel the shared operation.
