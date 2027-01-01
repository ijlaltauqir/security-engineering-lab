// Package config reads the settings file. Every mistake in the file is an error, because a gate
// that ignores half of its settings looks the same as a gate that works.
package config

import (
	"crypto/sha256"
	"encoding/hex"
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

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/files"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

const (
	maxFileBytes = 1 << 20
	maxTimeout   = time.Hour
	maxStale     = 24 * time.Hour
	maxSession   = 24 * time.Hour
	maxSecret    = 4 << 10
	maxFill      = time.Hour
)

// algorithms are the ones that zerogate can check. All of them have a private and a public key. There
// is no "HS256", because then the gate would need the secret, and could make tokens itself.
var algorithms = []string{"RS256", "ES256", "EdDSA"}

// Config is what the settings file says, after all checks.
type Config struct {
	Listen        string        `json:"listen"`
	TLS           *TLS          `json:"tls"` // nil if the clients come with http://
	WithoutLogin  bool          `json:"without_login"`
	Tokens        Tokens        `json:"tokens"`
	Login         *Login        `json:"login"` // nil if there is no login for browsers
	Policy        policy.Policy `json:"policy"`
	Routes        []Route       `json:"routes"`
	UpstreamTLS   *UpstreamTLS  `json:"upstream_tls"` // nil if nothing is special about https:// to upstreams
	RemoveHeaders []string      `json:"remove_headers"`
	Limits        Limits        `json:"limits"`
	RateLimits    RateLimits    `json:"rate_limits"`
	Breaker       Breaker       `json:"breaker"`
	Timeouts      Timeouts      `json:"timeouts"`
	Audit         *Audit        `json:"audit"`   // nil if the log is only on the standard output
	Metrics       *Metrics      `json:"metrics"` // nil if nobody wants them

	// Digest is the SHA-256 of the file, and it goes into the log. So who changes the rules for five minutes, and
	// then changes them back, leaves a trace.
	Digest string `json:"-"`
}

// Audit says where the log is that nobody can change without being noticed. Both are names of files.
type Audit struct {
	Log   string `json:"log"`
	State string `json:"state"` // the key for the next line, from "zerogate new-log"
}

// Metrics are numbers for a program that watches the gate, such as Prometheus.
type Metrics struct {
	Listen string `json:"listen"`
}

// TLS is for the connections of the clients. All names here are names of files.
type TLS struct {
	Certificate string `json:"certificate"` // shows the clients that we are the right gate
	Key         string `json:"key"`
	// The clients can show a certificate that this CA has signed. So we know from which device a request
	// comes, and a rule can ask for it.
	ClientCA string `json:"client_ca"`
	// With true, nobody comes in without such a certificate, whatever the rules say.
	RequireClientCertificate bool `json:"require_client_certificate"`
}

// UpstreamTLS is for the connections to all upstreams with https://.
type UpstreamTLS struct {
	Certificate string `json:"certificate"` // shows the upstream that it is really us
	Key         string `json:"key"`
	CA          string `json:"ca"` // who signs the certificates of the upstreams. Without it, all CAs of this computer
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
	StaleAfter  Duration `json:"stale_after"`
	GroupsClaim string   `json:"groups_claim"` // here, the provider writes the groups of the user
}

// Login is for people with a browser. All of it must be in the file, but not SecretFile.
type Login struct {
	ClientID     string `json:"client_id"`     // our name at the provider, for logins
	SecretFile   string `json:"secret_file"`   // our password at the provider, if it wants one
	AuthorizeURL URL    `json:"authorize_url"` // here, people log in
	TokenURL     URL    `json:"token_url"`     // here, the gate asks who it was
	// What we want to know, and not only who it is. Many providers say the groups only if we ask.
	Scopes []string `json:"scopes"`
	// After this time, the browser must go to the provider again. Until then, the gate does not notice
	// that somebody may not come in any more. So there is no default: somebody must decide this.
	Session Duration `json:"session"`

	Secret string `json:"-"` // from SecretFile by Load, and never from the settings
}

// Limits are about size.
type Limits struct {
	HeaderBytes           int   `json:"header_bytes"`
	HeaderCount           int   `json:"header_count"`
	BodyBytes             int64 `json:"body_bytes"`
	Connections           int   `json:"connections"`
	ConnectionsPerAddress int   `json:"connections_per_address"`
}

// RateLimits say how much one client can take. A user has the same limit on all of his computers. For
// somebody whom we do not know, the address counts, and there can be a whole office behind it.
type RateLimits struct {
	User     Rate `json:"user"`
	Stranger Rate `json:"stranger"`
}

// Rate is the limit for one client.
type Rate struct {
	PerMinute int `json:"per_minute"`
	Burst     int `json:"burst"`   // so many can come at once, after a quiet time
	AtOnce    int `json:"at_once"` // so many can wait for an answer at the same time
}

// Breaker says when the gate stops to ask an upstream that does not answer.
type Breaker struct {
	Clients int      `json:"clients"` // so many different ones got no answer
	Pause   Duration `json:"pause"`   // then nobody gets one for this time, and then some can try again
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
			Algorithms:  slices.Clone(algorithms),
			Refresh:     Duration{5 * time.Minute},
			StaleAfter:  Duration{time.Hour},
			GroupsClaim: "groups",
		},
		Limits: Limits{
			HeaderBytes: 16 << 10, HeaderCount: 100, BodyBytes: 10 << 20,
			Connections: 5000, ConnectionsPerAddress: 500,
		},
		RateLimits: RateLimits{
			User:     Rate{PerMinute: 3000, Burst: 500, AtOnce: 50},
			Stranger: Rate{PerMinute: 300, Burst: 100, AtOnce: 50},
		},
		Breaker: Breaker{Clients: 3, Pause: Duration{10 * time.Second}},
		Timeouts: Timeouts{
			Header:  Duration{5 * time.Second},
			Connect: Duration{5 * time.Second},
			Answer:  Duration{30 * time.Second},
			Total:   Duration{60 * time.Second},
			Idle:    Duration{60 * time.Second},
		},
	}
}

// Load reads and checks a settings file, and the file with our password.
func Load(path string) (Config, error) {
	cfg, err := LoadWithoutSecret(path)
	if err != nil || cfg.Login == nil || cfg.Login.SecretFile == "" {
		return cfg, err
	}
	if cfg.Login.Secret, err = readSecret(cfg.Login.SecretFile); err != nil {
		return Config{}, fmt.Errorf("%s: login: secret_file: %w", path, err)
	}
	return cfg, nil
}

// LoadWithoutSecret is enough to test the rules. This also happens in places where the password should
// never be, such as CI.
func LoadWithoutSecret(path string) (Config, error) {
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

// Parse reads settings, and fills in the defaults for what is not there. It opens no other file.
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
	digest := sha256.Sum256(data)
	cfg.Digest = hex.EncodeToString(digest[:])
	return cfg, nil
}

func (c *Config) check() error {
	if c.TLS != nil {
		if err := c.TLS.check(); err != nil {
			return fmt.Errorf("tls: %w", err)
		}
	}
	if err := c.checkListen(); err != nil {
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
	if !c.WithoutLogin {
		if err := c.Policy.Check(c.Hosts()); err != nil {
			return fmt.Errorf("policy: %w", err)
		}
	}
	if err := c.checkDevices(); err != nil {
		return err
	}
	if c.UpstreamTLS != nil {
		if err := c.UpstreamTLS.check(c.Routes); err != nil {
			return fmt.Errorf("upstream_tls: %w", err)
		}
	}
	for i, name := range c.RemoveHeaders {
		if !headerName.MatchString(name) {
			return fmt.Errorf("remove_headers[%d]: %q: use small letters, digits and '-'", i, name)
		}
	}
	if err := c.Limits.check(); err != nil {
		return fmt.Errorf("limits: %w", err)
	}
	if err := c.RateLimits.User.check(); err != nil {
		return fmt.Errorf("rate_limits: user: %w", err)
	}
	if err := c.RateLimits.Stranger.check(); err != nil {
		return fmt.Errorf("rate_limits: stranger: %w", err)
	}
	if err := c.Breaker.check(); err != nil {
		return fmt.Errorf("breaker: %w", err)
	}
	if err := c.Timeouts.check(); err != nil {
		return fmt.Errorf("timeouts: %w", err)
	}
	if c.Audit != nil && (c.Audit.Log == "" || c.Audit.State == "" || c.Audit.Log == c.Audit.State) {
		return errors.New("audit: log, state: there must be two files")
	}
	if c.Metrics != nil {
		if err := c.Metrics.check(); err != nil {
			return fmt.Errorf("metrics: listen: %w", err)
		}
	}
	return nil
}

// Hosts are the names of all services.
func (c *Config) Hosts() []string {
	hosts := make([]string, 0, len(c.Routes))
	for _, route := range c.Routes {
		hosts = append(hosts, route.Host)
	}
	return hosts
}

// checkLogin makes sure that a gate without a login is never an accident. Who forgets "tokens", or
// deletes it by mistake, gets an error, and not an open door.
func (c *Config) checkLogin() error {
	if c.WithoutLogin {
		if c.Tokens.Issuer != "" || c.Tokens.Audience != "" || c.Tokens.KeysURL.URL != nil || c.Login != nil ||
			c.Policy.Rules != nil {
			return errors.New("without_login: there are also tokens, a login or rules, so what is right?")
		}
		return nil
	}
	if err := c.Tokens.check(); err != nil {
		return fmt.Errorf("tokens: %w", err)
	}
	if c.Login != nil {
		if err := c.Login.check(); err != nil {
			return fmt.Errorf("login: %w", err)
		}
	}
	return nil
}

// checkListen makes sure that other computers only reach a gate that is safe to use from there.
func (c *Config) checkListen() error {
	loopback, err := isLoopback(c.Listen)
	if err != nil || loopback {
		return err
	}
	// On the way from another computer, everybody could read the tokens and use them.
	if c.TLS == nil {
		return fmt.Errorf("%q: without tls, only 127.0.0.1 or [::1] is possible", c.Listen)
	}
	if c.WithoutLogin && !c.TLS.RequireClientCertificate {
		return fmt.Errorf("%q: with without_login, everybody in the network could come in. "+
			"This is only possible with require_client_certificate", c.Listen)
	}
	return nil
}

// isLoopback says if only programs on this computer can reach an address.
func isLoopback(listen string) (bool, error) {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil {
		return false, fmt.Errorf("%q: this must be an address and a port, like 127.0.0.1:8600", listen)
	}
	return addr.Addr().IsLoopback(), nil
}

// The metrics have no login, and they say which services we have and how much somebody uses them.
func (m *Metrics) check() error {
	loopback, err := isLoopback(m.Listen)
	if err == nil && !loopback {
		err = fmt.Errorf("%q: only 127.0.0.1 or [::1] is possible", m.Listen)
	}
	return err
}

func (t *TLS) check() error {
	if t.Certificate == "" || t.Key == "" {
		return errors.New("certificate, key: both must be there")
	}
	if t.RequireClientCertificate && t.ClientCA == "" {
		return errors.New("client_ca: it is missing, so nobody could say which certificates are good")
	}
	return nil
}

// checkDevices finds settings that look as if only known devices can come in, but do not do it.
func (c *Config) checkDevices() error {
	asks := c.TLS != nil && c.TLS.ClientCA != ""
	used := asks && c.TLS.RequireClientCertificate
	for i, rule := range c.Policy.Rules {
		if rule.Devices == nil {
			continue
		}
		if !asks {
			return fmt.Errorf("policy: rules[%d]: devices: without tls.client_ca, nobody can show a certificate", i)
		}
		used = true
	}
	if asks && !used {
		return errors.New("tls: client_ca: this alone keeps nobody out. " +
			"It needs require_client_certificate, or a rule with devices")
	}
	return nil
}

func (u *UpstreamTLS) check(routes []Route) error {
	if (u.Certificate == "") != (u.Key == "") {
		return errors.New("certificate, key: there is only one of them")
	}
	if u.Certificate == "" && u.CA == "" {
		return errors.New("certificate, ca: at least one of them must be there")
	}
	if !slices.ContainsFunc(routes, func(route Route) bool { return route.Upstream.Scheme == "https" }) {
		return errors.New("no upstream begins with https://, so this would do nothing")
	}
	return nil
}

var (
	// A name in small letters, as in the DNS. An IP address fits too.
	hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	// With a '-' at the end, it stands for all names that begin like this.
	headerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	// From OAuth (RFC 6749): all visible letters of ASCII, but not '"' and '\'.
	scopeName = regexp.MustCompile(`^[!#-\[\]-~]+$`)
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
	// Who can change the keys on their way to us can be everybody.
	if err := t.KeysURL.checkSafe(); err != nil {
		return fmt.Errorf("keys_url: %w", err)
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
	if t.GroupsClaim == "" {
		return errors.New("groups_claim: it is empty")
	}
	// If it was shorter, there would be a time without keys before each refresh.
	if t.StaleAfter.Duration <= t.Refresh.Duration || t.StaleAfter.Duration > maxStale {
		return fmt.Errorf("stale_after: %s is not between refresh and %s", t.StaleAfter, maxStale)
	}
	return nil
}

func (l *Login) check() error {
	if l.ClientID == "" {
		return errors.New("client_id: it is missing")
	}
	// People write their password there.
	if err := l.AuthorizeURL.checkSafe(); err != nil {
		return fmt.Errorf("authorize_url: %w", err)
	}
	// Our secret goes there, and the name of the user comes back.
	if err := l.TokenURL.checkSafe(); err != nil {
		return fmt.Errorf("token_url: %w", err)
	}
	if l.Session.Duration < time.Minute || l.Session.Duration > maxSession {
		return fmt.Errorf("session: %s is not between 1m0s and %s", l.Session, maxSession)
	}
	for i, scope := range l.Scopes {
		if !scopeName.MatchString(scope) {
			return fmt.Errorf("scopes[%d]: %q: this must be one word", i, scope)
		}
	}
	return nil
}

// readSecret reads a password from a file that is only for its owner. In the settings, it would
// sooner or later be in a Git repository.
func readSecret(path string) (string, error) {
	data, err := files.ReadSecret(path, maxSecret)
	if err != nil {
		return "", err
	}
	secret := strings.TrimRight(string(data), "\r\n") // most editors add a line break
	// OAuth allows only these letters. So this also finds a second line, and the invisible bytes that
	// some editors write at the beginning.
	strange := strings.ContainsFunc(secret, func(char rune) bool { return char < ' ' || char > '~' })
	if secret == "" || strange {
		return "", fmt.Errorf("%s: this must be one line of ASCII", path)
	}
	return secret, nil
}

// checkSafe is for the addresses of the provider. Nobody on the way may read or change what we say to
// each other, so http:// is only good if it does not leave this computer.
func (u URL) checkSafe() error {
	if err := u.check(); err != nil {
		return err
	}
	if !u.IsSafe() {
		return fmt.Errorf("%q: http:// is only possible for 127.0.0.1 or [::1]", u)
	}
	return nil
}

// IsSafe says if nobody on the way can read or change what we send there.
func (u URL) IsSafe() bool {
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || err == nil && ip.IsLoopback()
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
	if l.Connections < 1 || l.Connections > 1_000_000 {
		return fmt.Errorf("connections: %d is not between 1 and 1000000", l.Connections)
	}
	if l.ConnectionsPerAddress < 1 || l.ConnectionsPerAddress > l.Connections {
		return fmt.Errorf("connections_per_address: %d is not between 1 and connections (%d)",
			l.ConnectionsPerAddress, l.Connections)
	}
	return nil
}

func (r Rate) check() error {
	// Here too, somebody could believe that 0 means "no limit", and somebody else "nothing".
	for _, limit := range []struct {
		name  string
		value int
	}{{"per_minute", r.PerMinute}, {"burst", r.Burst}, {"at_once", r.AtOnce}} {
		if limit.value < 1 || limit.value > 1_000_000 {
			return fmt.Errorf("%s: %d is not between 1 and 1000000", limit.name, limit.value)
		}
	}
	// The gate remembers a client until he can send a whole burst again. So this cannot be a month.
	if fill := time.Minute / time.Duration(r.PerMinute) * time.Duration(r.Burst); fill > maxFill {
		return fmt.Errorf("burst: with %d in a minute, %d need %s, and this is longer than %s",
			r.PerMinute, r.Burst, fill, maxFill)
	}
	return nil
}

func (b Breaker) check() error {
	// With 1, a single user with a page that is too slow could close a service for everybody.
	if b.Clients < 2 || b.Clients > 1000 {
		return fmt.Errorf("clients: %d is not between 2 and 1000", b.Clients)
	}
	if b.Pause.Duration < time.Second || b.Pause.Duration > maxTimeout {
		return fmt.Errorf("pause: %s is not between 1s and %s", b.Pause, maxTimeout)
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
