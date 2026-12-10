# Wiki Saikou CLI

Build from the repository root with Go 1.22+:

```sh
go build -o wiki-saikou ./cmd/wiki-saikou
./wiki-saikou --help
```

Install from this checkout with `go install ./cmd/wiki-saikou`. After the CLI
is published in a module revision, it can also be installed via
`go install github.com/moegirlwiki/wiki-saikou-go/cmd/wiki-saikou@<version>`.

### Use

```sh
# Anonymous Action API request
wiki-saikou api --endpoint https://www.mediawiki.org/w/api.php \
  action=query meta=siteinfo

# Supply WIKISAIKOU_PASSWORD via a secret store, or use --password-stdin.
wiki-saikou login --profile example --endpoint https://example.org/w/api.php \
  --username 'Example@cli'

wiki-saikou api --profile example action=query meta=userinfo
wiki-saikou api --profile example --method POST action=query meta=userinfo
wiki-saikou logout --profile example
```

Pass CLI options before the API parameters. Repeated keys become MediaWiki pipe-separated values. `api` writes the original JSON to
stdout; API and transport failures exit nonzero and diagnostics go to stderr.
Requests using a profile go only to the saved origin. Requests are not
automatically paginated, and POST does not automatically fetch a CSRF token.

Profiles contain session cookies, not passwords. They are stored in the
current user's config directory; on Unix, newly created profile files have
mode 0600. Treat those files as credentials. A named profile with expired
cookies must be logged in again. If a server logout fails, the CLI still
removes the local session and reports the server error.
