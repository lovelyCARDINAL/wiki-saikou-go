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

Cookie input accepts Go cookie records, the JSON produced by `ExportCookies`, or
a raw Cookie header. Export contains cookies applicable to the configured Action
endpoint, not the browser or Node cookie jar's full per-domain storage. The
caller must store exported session credentials securely. For custom lifetimes
or persistence beyond one endpoint, provide a custom HTTP client or cookie jar.

The Fexios request context, hooks, browser auto-discovery and JavaScript-specific
configuration are not included. Use a Go HTTP transport or its middleware for
custom request hooks.
