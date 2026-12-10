# Wiki Saikou CLI

Build from the repository root with Go 1.22+:

```sh
go build -o wiki ./cmd/wiki
./wiki --help
```

Install from this checkout with `go install ./cmd/wiki`. After the CLI
is published in a module revision, it can also be installed via
`go install github.com/moegirlwiki/wiki-saikou-go/cmd/wiki@<version>`.

### Use

```sh
# Anonymous Action API request
wiki api --endpoint https://www.mediawiki.org/w/api.php \
  action=query meta=siteinfo

# Enter the password at the hidden prompt, or use WIKISAIKOU_PASSWORD.
wiki login --profile example --endpoint https://example.org/w/api.php \
  --username 'Example@cli'

wiki api --profile example action=query meta=userinfo
wiki api --profile example --method POST action=query meta=userinfo
wiki logout --profile example
```

Interactive login prompts without echo when no password is supplied. Use
`--password-stdin` with a pipe or redirected file, or supply
`WIKISAIKOU_PASSWORD` from a secret store for automation. No prompt is shown
without a terminal. Login verifies the authenticated user before writing
the profile; a failed verification leaves any existing profile intact.

Pass CLI options before the API parameters. Repeated keys become MediaWiki pipe-separated values. `api` writes the original JSON to
stdout when the response is valid JSON. API and transport failures exit nonzero
and diagnostics go to stderr; HTML error pages are not printed to stdout.
Requests using a profile go only to the saved origin. Authenticated HTTP
is allowed only for loopback IPs and `localhost`, which is dialed directly
over loopback without a proxy or DNS lookup. Requests are not
automatically paginated, and POST does not automatically fetch a CSRF token.

Profiles contain session cookies, not passwords. They are stored in the
current user's config directory; on Unix, newly created profile files have
mode 0600. Treat those files as credentials. A named profile with expired
cookies must be logged in again. Cookie changes are saved after each request.
Commands using the same profile run one at a time (up to a minute waiting for
the profile lock); separate profiles can run in parallel. If a server logout
fails, the CLI still removes the local session and reports the server error.
