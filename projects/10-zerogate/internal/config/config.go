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
	"strconv"
	"strings"
	"time"
)

const (
	maxFileBytes = 1 << 20
	maxTimeout   = time.Hour
)

// Config is what the settings file says, after all checks.
type Config struct {
	Listen        string   `json:"listen"`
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

// checkListen takes only addresses of this computer. zerogate does not check who somebody is yet,
// so on another address it would be an open door, and not a gate.
func checkListen(listen string) error {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil {
		return fmt.Errorf("%q: this must be an address and a port, like 127.0.0.1:8600", listen)
	}
	if !addr.Addr().IsLoopback() {
		return fmt.Errorf("%q: zerogate has no login yet, so only 127.0.0.1 or [::1] is possible", listen)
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
	if strings.TrimSuffix(u.Path, "/") != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("%q: only the host and the port are possible, and no path", u)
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
