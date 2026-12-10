package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gofrs/flock"
	"github.com/moegirlwiki/wiki-saikou-go/mwapi"
	"golang.org/x/term"
)

const usage = `Usage: wiki <command> [options]

  login  --endpoint URL --username USER [--profile NAME] [--password-stdin]
  api    [--profile NAME | --endpoint URL] [--method GET|POST] key=value ...
  logout [--profile NAME]

Login reads WIKISAIKOU_PASSWORD or prompts on a terminal without echo.
Use --password-stdin to read from a pipe or file, not a terminal.
The default profile is "default". api --endpoint makes an anonymous request.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		_, err := fmt.Fprint(out, usage)
		return err
	}
	command := args[0]
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(errOut)
	profile := fs.String("profile", "", "named local session (default: default)")
	var endpoint, username, method string
	var passwordStdin bool
	switch command {
	case "login":
		fs.StringVar(&endpoint, "endpoint", "", "absolute Action API URL")
		fs.StringVar(&username, "username", "", "MediaWiki bot username")
		fs.BoolVar(&passwordStdin, "password-stdin", false, "read one password line from a pipe or file")
	case "api":
		fs.StringVar(&endpoint, "endpoint", "", "absolute Action API URL for anonymous use")
		fs.StringVar(&method, "method", "GET", "HTTP method (GET or POST)")
	case "logout":
	default:
		return fmt.Errorf("unknown command %q; see wiki --help", command)
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if command != "api" && fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if command == "api" {
		params := make(url.Values)
		for _, pair := range fs.Args() {
			key, value, ok := strings.Cut(pair, "=")
			if !ok || key == "" {
				return errors.New("API parameters must be key=value pairs")
			}
			if key == "format" && value != "json" {
				return errors.New("only format=json is supported")
			}
			params.Add(key, value)
		}
		if params.Get("action") == "" {
			return errors.New("an action= parameter is required")
		}
		method = strings.ToUpper(method)
		if method != "GET" && method != "POST" {
			return errors.New("--method must be GET or POST")
		}
		if endpoint != "" && *profile != "" {
			return errors.New("--endpoint (anonymous) and --profile cannot be used together")
		}
		var resp *mwapi.Response
		var err error
		if endpoint != "" {
			c, openErr := newClient(endpoint, false)
			if openErr != nil {
				return openErr
			}
			resp, err = request(ctx, c, method, params)
		} else {
			path, pathErr := profilePath(*profile)
			if pathErr != nil {
				return pathErr
			}
			resp, err = requestProfile(ctx, path, method, params)
		}
		if resp != nil && json.Valid(resp.Raw) {
			if _, writeErr := out.Write(resp.Raw); writeErr != nil {
				return writeErr
			}
			if resp.Raw[len(resp.Raw)-1] != '\n' {
				if _, writeErr := fmt.Fprintln(out); writeErr != nil {
					return writeErr
				}
			}
		}
		return err
	}

	path, err := profilePath(*profile)
	if err != nil {
		return err
	}
	if command == "logout" {
		unlock, err := lockProfile(ctx, path)
		if err != nil {
			return err
		}
		defer unlock()
		c, _, err := loadClient(ctx, path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil && !errors.Is(err, errInvalidProfile) {
			return err
		}
		logoutErr := err
		if logoutErr == nil {
			logoutErr = c.Logout(ctx)
		}
		removeErr := os.Remove(path)
		if errors.Is(removeErr, os.ErrNotExist) {
			removeErr = nil
		}
		if logoutErr != nil && removeErr == nil {
			return fmt.Errorf("local session removed; server logout failed: %w", logoutErr)
		}
		return errors.Join(logoutErr, removeErr)
	}

	if username == "" {
		return errors.New("--username is required")
	}
	c, err := newClient(endpoint, true)
	if err != nil {
		return err
	}
	unlock, err := lockProfile(ctx, path)
	if err != nil {
		return err
	}
	defer unlock()
	password, err := loginPassword(in, errOut, os.Getenv("WIKISAIKOU_PASSWORD"), passwordStdin)
	if err != nil {
		return err
	}
	autoRelogin := false
	result, err := c.LoginWithOptions(ctx, mwapi.LoginOptions{
		Username: username, Password: password, AutoRelogin: &autoRelogin,
	})
	if err != nil {
		return err
	}
	if result.LgName == "" {
		return errors.New("login did not return a username")
	}
	if err := verifyLogin(ctx, c, result.LgName); err != nil {
		return err
	}
	jar, err := c.ExportCookies()
	if err != nil {
		return err
	}
	if string(jar) == "[]" {
		return errors.New("login did not return session cookies")
	}
	if err := saveProfile(path, session{Endpoint: endpoint, Username: result.LgName, Cookies: jar}); err != nil {
		return err
	}
	_, err = fmt.Fprintf(errOut, "Logged in as %s\n", result.LgName)
	return err
}

func loginPassword(in io.Reader, errOut io.Writer, envPassword string, fromStdin bool) (string, error) {
	file, isFile := in.(*os.File)
	tty := isFile && term.IsTerminal(int(file.Fd()))
	var password string
	switch {
	case fromStdin:
		if tty {
			return "", errors.New("--password-stdin expects a pipe or file; omit it for hidden terminal input")
		}
		line, err := bufio.NewReader(io.LimitReader(in, 65537)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if len(line) > 65536 {
			return "", errors.New("password input exceeds 64 KiB")
		}
		password = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	case envPassword != "":
		password = envPassword
	case tty:
		fd := int(file.Fd())
		state, err := term.MakeRaw(fd)
		if err != nil {
			return "", err
		}
		// Raw mode lets ReadPassword handle Ctrl+C itself, so the deferred
		// restore runs even when the user cancels at the prompt.
		defer term.Restore(fd, state)
		t := term.NewTerminal(struct {
			io.Reader
			io.Writer
		}{in, errOut}, "")
		password, err = t.ReadPassword("Password: ")
		if errors.Is(err, io.EOF) {
			fmt.Fprint(errOut, "\r\n")
			return "", errors.New("password entry canceled")
		}
		if err != nil {
			return "", err
		}
	default:
		return "", errors.New("set WIKISAIKOU_PASSWORD or pass --password-stdin")
	}
	if password == "" {
		return "", errors.New("password cannot be empty")
	}
	return password, nil
}

func verifyLogin(ctx context.Context, c *mwapi.Client, username string) error {
	resp, err := c.Get(ctx, url.Values{
		"action": {"query"}, "meta": {"userinfo"}, "assertuser": {username},
	})
	if err != nil {
		return fmt.Errorf("verify login session: %w", err)
	}
	var result struct {
		Query struct {
			User struct {
				ID   int    `json:"id"`
				Name string `json:"name"`
			} `json:"userinfo"`
		} `json:"query"`
	}
	if err := resp.Into(&result); err != nil {
		return fmt.Errorf("verify login session: %w", err)
	}
	if result.Query.User.ID <= 0 || result.Query.User.Name != username {
		return errors.New("login cookies do not authenticate the reported username")
	}
	return nil
}

func request(ctx context.Context, c *mwapi.Client, method string, params url.Values) (*mwapi.Response, error) {
	var resp *mwapi.Response
	var err error
	if method == "POST" {
		resp, err = c.Post(ctx, params)
	} else {
		resp, err = c.Get(ctx, params)
	}
	if _, isAPI := mwapi.IsMediaWikiApiError(err); isAPI && resp != nil && json.Valid(resp.Raw) {
		// The original MediaWiki diagnostic is written to stdout by the caller.
		err = errors.New("MediaWiki API returned an error")
	}
	return resp, err
}

func requestProfile(ctx context.Context, path, method string, params url.Values) (*mwapi.Response, error) {
	unlock, err := lockProfile(ctx, path)
	if err != nil {
		return nil, err
	}
	defer unlock()
	c, s, err := loadClient(ctx, path)
	if err != nil {
		return nil, err
	}
	before, err := c.ExportCookies()
	if err != nil {
		return nil, err
	}
	resp, reqErr := request(ctx, c, method, params)
	after, err := c.ExportCookies()
	if err == nil && !bytes.Equal(before, after) {
		s.Cookies = after
		err = saveProfile(path, s)
	}
	if err != nil {
		return resp, errors.Join(reqErr, fmt.Errorf("save updated session: %w", err))
	}
	return resp, reqErr
}

func newClient(endpoint string, authenticated bool) (*mwapi.Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("provide an absolute --endpoint HTTP(S) URL without credentials")
	}
	var transport http.RoundTripper
	if authenticated && u.Scheme == "http" {
		isLocalhost := strings.EqualFold(u.Hostname(), "localhost")
		if ip := net.ParseIP(u.Hostname()); !isLocalhost && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("authenticated requests require HTTPS (except localhost and loopback IPs)")
		}
		local := http.DefaultTransport.(*http.Transport).Clone()
		local.Proxy = nil
		if isLocalhost {
			// Keep the HTTP Host as localhost, but never resolve it via DNS
			// or an OS hosts entry when sending credentials over cleartext.
			local.DialContext = dialLocalhost
		}
		transport = local
	}
	hc := &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 || req.URL.Scheme != u.Scheme || !strings.EqualFold(req.URL.Host, u.Host) || req.URL.User != nil {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	return mwapi.NewClient(endpoint, mwapi.WithHTTPClient(hc), mwapi.WithThrowOnApiError(true))
}

func dialLocalhost(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(host, "localhost") {
		return nil, errors.New("localhost transport only accepts localhost")
	}
	var d net.Dialer
	conn, ipv4Err := d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	if ipv4Err == nil {
		return conn, nil
	}
	conn, ipv6Err := d.DialContext(ctx, network, net.JoinHostPort("::1", port))
	if ipv6Err == nil {
		return conn, nil
	}
	return nil, errors.Join(ipv4Err, ipv6Err)
}

type session struct {
	Endpoint string          `json:"endpoint"`
	Username string          `json:"username"`
	Cookies  json.RawMessage `json:"cookies"`
}

var profileName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func profilePath(name string) (string, error) {
	if name == "" {
		name = "default"
	}
	if !profileName.MatchString(name) {
		return "", errors.New("profile name must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens or underscores (maximum 64 characters)")
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "wiki-saikou", "profile-"+name+".json"), nil
}

// Use a separate, persistent lock file: replacing or removing the profile
// must not let another process take a lock on a different inode.
func lockProfile(ctx context.Context, path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	lock := flock.New(path+".lock", flock.SetPermissions(0600))
	wait, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	ok, err := lock.TryLockContext(wait, 100*time.Millisecond)
	if err != nil || !ok {
		_ = lock.Close()
		if err == nil {
			err = errors.New("profile is busy")
		}
		return nil, fmt.Errorf("lock local profile: %w", err)
	}
	return func() { _ = lock.Close() }, nil
}

var errInvalidProfile = errors.New("invalid local profile")

func loadClient(ctx context.Context, path string) (*mwapi.Client, session, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, session{}, fmt.Errorf("read local profile (run wiki login first): %w", err)
	}
	var s session
	if err := json.Unmarshal(b, &s); err != nil || s.Username == "" || len(s.Cookies) == 0 {
		return nil, session{}, fmt.Errorf("%w; run wiki login again", errInvalidProfile)
	}
	c, err := newClient(s.Endpoint, true)
	if err != nil {
		return nil, session{}, fmt.Errorf("invalid endpoint in local profile; run wiki login again: %w: %w", errInvalidProfile, err)
	}
	_, err = c.LoginWithOptions(ctx, mwapi.LoginOptions{CookiesJSON: s.Cookies, AssertUser: s.Username, SkipVerification: true})
	if err != nil && ctx.Err() == nil {
		err = fmt.Errorf("%w; run wiki login again: %w", errInvalidProfile, err)
	}
	return c, s, err
}

func saveProfile(path string, s session) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".profile-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := json.NewEncoder(f).Encode(s); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
