// Package config reads the settings file. Every mistake in the file is an error, because a gate
// that ignores half of its settings looks the same as a gate that works.
package config

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxFileBytes = 1 << 20
	maxTimeout   = time.Hour
	maxStale     = 24 * time.Hour
)

// algorithms are the ones that zerogate can check. All of them have a private and a public key. There
// is no "HS256", because then the gate would need the secret, and could make tokens itself.
var algorithms = []string{"RS256", "ES256", "EdDSA"}

// Config is what the settings file says, after all checks.
type Config struct {
	Listen        string   `json:"listen"`
	WithoutLogin  bool     `json:"without_login"`
	Tokens        Tokens   `json:"tokens"`
	Routes        []Route  `json:"routes"`
	RemoveHeaders []string `json:"remove_headers"`
	Limits        Limits   `json:"limits"`
	Timeouts      Timeouts `json:"timeouts"`
}

// Route sends all requests for one public name to one upstream, the program behind the gate.
type Route struct {
	Host     string `json:"host"`
	Upstream URL    `json:"upstream"`
}

// Tokens says which tokens are good, and where the keys are to check them.
type Tokens struct {
	Issuer     string   `json:"issuer"`     // who has made the token: the identity provider
	Audience   string   `json:"audience"`   // for whom it is: our name at the provider
	KeysURL    URL      `json:"keys_url"`   // the public keys of the provider (JWKS)
	Algorithms []string `json:"algorithms"` // everything else is refused
	Refresh    Duration `json:"refresh"`    // so often, we look if the keys are still the same
	// If we cannot reach the provider for so long, the keys that we have are not good any more.
	StaleAfter Duration `json:"stale_after"`
}

// Limits are about size.
type Limits struct {
	HeaderBytes int   `json:"header_bytes"`
	HeaderCount int   `json:"header_count"`
	BodyBytes   int64 `json:"body_bytes"`
}

// Timeouts are about time.
type Timeouts struct {
	Header  Duration `json:"header"`  // the client sends its headers
	Connect Duration `json:"connect"` // the upstream takes the connection
	Answer  Duration `json:"answer"`  // the upstream starts to answer
	Total   Duration `json:"total"`   // everything after the headers, until the last byte
	Idle    Duration `json:"idle"`    // an open connection waits for the next request
}

// Duration is written as a text like "5s" in the file.
type Duration struct{ time.Duration }

// UnmarshalText is called by the JSON package for each text that becomes a Duration.
func (d *Duration) UnmarshalText(text []byte) (err error) {
	d.Duration, err = time.ParseDuration(string(text))
	return err
}

// URL is the address of an upstream, like "http://127.0.0.1:9001".
type URL struct{ *url.URL }

// UnmarshalText is called by the JSON package for each text that becomes a URL.
func (u *URL) UnmarshalText(text []byte) error {
	parsed, err := url.Parse(string(text))
	if err != nil {
		// Only the reason. The whole message has the address in it, and maybe a password.
		return errors.Unwrap(err)
	}
	u.URL = parsed
	return nil
}

func defaults() Config {
	return Config{
		Listen: "127.0.0.1:8600",
		Tokens: Tokens{
			Algorithms: slices.Clone(algorithms),
			Refresh:    Duration{5 * time.Minute},
			StaleAfter: Duration{time.Hour},
		},
		Limits: Limits{HeaderBytes: 16 << 10, HeaderCount: 100, BodyBytes: 10 << 20},
		Timeouts: Timeouts{
			Header:  Duration{5 * time.Second},
			Connect: Duration{5 * time.Second},
			Answer:  Duration{30 * time.Second},
			Total:   Duration{60 * time.Second},
			Idle:    Duration{60 * time.Second},
		},
	}
}

// Load reads and checks a settings file.
func Load(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer file.Close()
	cfg, err := Parse(file)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse reads settings, and fills in the defaults for what is not there.
func Parse(r io.Reader) (Config, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxFileBytes+1))
	if err != nil {
		return Config{}, err
	}
	if len(data) > maxFileBytes {
		return Config{}, fmt.Errorf("larger than %d bytes", maxFileBytes)
	}
	cfg := defaults()
	// Version 2 of the package also refuses the same name twice, and "Listen" for "listen".
	// Version 1 takes the last one of them, and says nothing.
	if err := json.Unmarshal(data, &cfg, json.RejectUnknownMembers(true)); err != nil {
		return Config{}, err
	}
	if err := cfg.check(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c *Config) check() error {
	if err := checkListen(c.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if err := c.checkLogin(); err != nil {
		return err
	}
	if len(c.Routes) == 0 {
		return errors.New("routes: there must be at least one")
	}
	seen := map[string]bool{}
	for i, route := range c.Routes {
		if err := route.check(); err != nil {
			return fmt.Errorf("routes[%d]: %w", i, err)
		}
		if seen[route.Host] {
			return fmt.Errorf("routes[%d]: host: %q is there twice", i, route.Host)
		}
		seen[route.Host] = true
	}
	for i, name := range c.RemoveHeaders {
		if !headerName.MatchString(name) {
			return fmt.Errorf("remove_headers[%d]: %q: use small letters, digits and '-'", i, name)
		}
	}
	if err := c.Limits.check(); err != nil {
		return fmt.Errorf("limits: %w", err)
	}
	if err := c.Timeouts.check(); err != nil {
		return fmt.Errorf("timeouts: %w", err)
	}
	return nil
}

// checkLogin makes sure that a gate without a login is never an accident. Who forgets "tokens", or
// deletes it by mistake, gets an error, and not an open door.
func (c *Config) checkLogin() error {
	if !c.WithoutLogin {
		if err := c.Tokens.check(); err != nil {
			return fmt.Errorf("tokens: %w", err)
		}
		return nil
	}
	if c.Tokens.Issuer != "" || c.Tokens.Audience != "" || c.Tokens.KeysURL.URL != nil {
		return errors.New("without_login: there are also tokens, so what is right?")
	}
	return nil
}

// checkListen takes only addresses of this computer. There is no TLS for clients yet, so on the way
// from another computer, everybody could read the tokens and use them.
func checkListen(listen string) error {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil {
		return fmt.Errorf("%q: this must be an address and a port, like 127.0.0.1:8600", listen)
	}
	if !addr.Addr().IsLoopback() {
		return fmt.Errorf("%q: zerogate has no TLS yet, so only 127.0.0.1 or [::1] is possible", listen)
	}
	return nil
}

var (
	// A name in small letters, as in the DNS. An IP address fits too.
	hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	// With a '-' at the end, it stands for all names that begin like this.
	headerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
)

func (r Route) check() error {
	if !hostName.MatchString(r.Host) || len(r.Host) > 253 {
		return fmt.Errorf("host: %q: this must be a name in small letters, without a port", r.Host)
	}
	if err := r.Upstream.check(); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	if u := r.Upstream; strings.TrimSuffix(u.Path, "/") != "" || u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("upstream: %q: only the host and the port are possible, and no path", u)
	}
	return nil
}

func (t Tokens) check() error {
	if t.Issuer == "" {
		return errors.New("issuer: it is missing. Without it, nobody can be checked")
	}
	if t.Audience == "" {
		return errors.New("audience: it is missing. Without it, tokens for other programs would work")
	}
	if err := t.KeysURL.check(); err != nil {
		return fmt.Errorf("keys_url: %w", err)
	}
	// Who can change the keys on their way to us can be everybody.
	if ip, err := netip.ParseAddr(t.KeysURL.Hostname()); t.KeysURL.Scheme != "https" &&
		(err != nil || !ip.IsLoopback()) {
		return fmt.Errorf("keys_url: %q: http:// is only possible for 127.0.0.1 or [::1]", t.KeysURL)
	}
	if len(t.Algorithms) == 0 {
		return errors.New("algorithms: there must be at least one")
	}
	for i, name := range t.Algorithms {
		if !slices.Contains(algorithms, name) {
			return fmt.Errorf("algorithms[%d]: %q is not one of %s", i, name, strings.Join(algorithms, ", "))
		}
	}
	if t.Refresh.Duration < time.Minute || t.Refresh.Duration > maxTimeout {
		return fmt.Errorf("refresh: %s is not between 1m0s and %s", t.Refresh, maxTimeout)
	}
	// If it was shorter, there would be a time without keys before each refresh.
	if t.StaleAfter.Duration <= t.Refresh.Duration || t.StaleAfter.Duration > maxStale {
		return fmt.Errorf("stale_after: %s is not between refresh and %s", t.StaleAfter, maxStale)
	}
	return nil
}

func (u URL) check() error {
	if u.URL == nil {
		return errors.New("it is missing")
	}
	if u.User != nil {
		// Without the address in the message, because there is a password in it.
		return errors.New("a user or a password is not possible here")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%q: it must begin with http:// or https://", u)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%q: there is no host", u)
	}
	if port := u.Port(); port != "" && !ValidPort(port) {
		return fmt.Errorf("%q: %q is not a port", u, port)
	}
	if u.Fragment != "" {
		return fmt.Errorf("%q: a part after '#' is not possible", u)
	}
	return nil
}

func (l Limits) check() error {
	// For net/http, zero means "the default", and for our own limit it would mean "nothing".
	// Nobody who writes 0 can know this, so it is an error.
	if l.HeaderBytes < 1024 || l.HeaderBytes > 1<<20 {
		return fmt.Errorf("header_bytes: %d is not between 1024 and 1048576", l.HeaderBytes)
	}
	if l.HeaderCount < 10 || l.HeaderCount > 1000 {
		return fmt.Errorf("header_count: %d is not between 10 and 1000", l.HeaderCount)
	}
	if l.BodyBytes < 1 {
		return fmt.Errorf("body_bytes: %d is not larger than 0", l.BodyBytes)
	}
	return nil
}

func (t Timeouts) check() error {
	for _, timeout := range []struct {
		name  string
		value time.Duration
	}{
		{"header", t.Header.Duration},
		{"connect", t.Connect.Duration},
		{"answer", t.Answer.Duration},
		{"total", t.Total.Duration},
		{"idle", t.Idle.Duration},
	} {
		// In net/http, a timeout of zero means that there is none.
		if timeout.value <= 0 || timeout.value > maxTimeout {
			return fmt.Errorf("%s: %s is not between 0 and %s", timeout.name, timeout.value, maxTimeout)
		}
	}
	if t.Connect.Duration > t.Total.Duration || t.Answer.Duration > t.Total.Duration {
		return errors.New("connect and answer are parts of total, so they cannot be longer")
	}
	return nil
}

// ValidPort says if a text is a port number. "@evil.example" and "+80" are not.
func ValidPort(port string) bool {
	number, err := strconv.ParseUint(port, 10, 16)
	return err == nil && number > 0
}
