package main

import (
	"bufio"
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

	"github.com/moegirlwiki/wiki-saikou-go/mwapi"
)

const usage = `Usage: wiki-saikou <command> [options]

  login  --endpoint URL --username USER [--profile NAME] [--password-stdin]
  api    [--profile NAME | --endpoint URL] [--method GET|POST] key=value ...
  logout [--profile NAME]

Without --password-stdin, login reads WIKISAIKOU_PASSWORD.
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
		fs.BoolVar(&passwordStdin, "password-stdin", false, "read one password line from stdin")
	case "api":
		fs.StringVar(&endpoint, "endpoint", "", "absolute Action API URL for anonymous use")
		fs.StringVar(&method, "method", "GET", "HTTP method (GET or POST)")
	case "logout":
	default:
		return fmt.Errorf("unknown command %q; see wiki-saikou --help", command)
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
		var c *mwapi.Client
		var err error
		if endpoint != "" {
			c, err = newClient(endpoint, false)
		} else {
			var path string
			path, err = profilePath(*profile)
			if err == nil {
				c, err = loadClient(ctx, path)
			}
		}
		if err != nil {
			return err
		}
		var resp *mwapi.Response
		if method == "POST" {
			resp, err = c.Post(ctx, params)
		} else {
			resp, err = c.Get(ctx, params)
		}
		if resp != nil && len(resp.Raw) > 0 {
			if _, writeErr := out.Write(resp.Raw); writeErr != nil {
				return writeErr
			}
			if resp.Raw[len(resp.Raw)-1] != '\n' {
				if _, writeErr := fmt.Fprintln(out); writeErr != nil {
					return writeErr
				}
			}
		}
		if _, isAPI := mwapi.IsMediaWikiApiError(err); isAPI && resp != nil {
			// The original MediaWiki diagnostic is already on stdout.
			return errors.New("MediaWiki API returned an error")
		}
		return err
	}

	path, err := profilePath(*profile)
	if err != nil {
		return err
	}
	if command == "logout" {
		c, err := loadClient(ctx, path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		logoutErr := c.Logout(ctx)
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
	password := os.Getenv("WIKISAIKOU_PASSWORD")
	if passwordStdin {
		line, readErr := bufio.NewReader(io.LimitReader(in, 65537)).ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		if len(line) > 65536 {
			return errors.New("password input exceeds 64 KiB")
		}
		password = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	}
	if password == "" {
		return errors.New("set WIKISAIKOU_PASSWORD or pass --password-stdin")
	}
	result, err := c.Login(ctx, username, password)
	if err != nil {
		return err
	}
	jar, err := c.ExportCookies()
	if err != nil {
		return err
	}
	// Do not replace a saved profile if the response did not create a session.
	if result.LgName == "" || string(jar) == "[]" {
		return errors.New("login did not return a username and session cookies")
	}
	if err := saveProfile(path, session{Endpoint: endpoint, Username: result.LgName, Cookies: jar}); err != nil {
		return err
	}
	_, err = fmt.Fprintf(errOut, "Logged in as %s\n", result.LgName)
	return err
}

func newClient(endpoint string, authenticated bool) (*mwapi.Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("provide an absolute --endpoint HTTP(S) URL without credentials")
	}
	if authenticated && u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return nil, errors.New("authenticated requests require HTTPS (except loopback IPs)")
		}
	}
	hc := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 || req.URL.Scheme != u.Scheme || !strings.EqualFold(req.URL.Host, u.Host) || req.URL.User != nil {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	return mwapi.NewClient(endpoint, mwapi.WithHTTPClient(hc), mwapi.WithThrowOnApiError(true))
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

func loadClient(ctx context.Context, path string) (*mwapi.Client, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read local profile (run wiki-saikou login first): %w", err)
	}
	var s session
	if err := json.Unmarshal(b, &s); err != nil || s.Username == "" || len(s.Cookies) == 0 {
		return nil, errors.New("invalid local profile; run wiki-saikou login again")
	}
	c, err := newClient(s.Endpoint, true)
	if err != nil {
		return nil, err
	}
	_, err = c.LoginWithOptions(ctx, mwapi.LoginOptions{CookiesJSON: s.Cookies, AssertUser: s.Username, SkipVerification: true})
	return c, err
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
