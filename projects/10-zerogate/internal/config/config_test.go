package config

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	route = `{"host": "wiki.example.com", "upstream": "http://127.0.0.1:9001"}`

	// Most tests here are not about the login.
	open = `"without_login": true, `

	rules = `"policy": {"rules": [{"name": "all", "effect": "allow", "users": ["*"], "hosts": ["*"]}]}`
)

func TestTheExampleWorks(t *testing.T) {
	cfg, err := Load("../../examples/zerogate.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Routes) != 4 || cfg.Routes[0].Upstream.Host != "127.0.0.1:9001" {
		t.Errorf("routes: %v", cfg.Routes)
	}
	// The README says that these are the defaults.
	if cfg.Limits != defaults().Limits || cfg.Timeouts != defaults().Timeouts ||
		cfg.RateLimits != defaults().RateLimits || cfg.Breaker != defaults().Breaker {
		t.Errorf("not the defaults: %+v, %+v, %+v, %+v", cfg.Limits, cfg.Timeouts, cfg.RateLimits, cfg.Breaker)
	}
	tokens := defaults().Tokens
	if !slices.Equal(cfg.Tokens.Algorithms, tokens.Algorithms) || cfg.Tokens.Refresh != tokens.Refresh ||
		cfg.Tokens.StaleAfter != tokens.StaleAfter || cfg.WithoutLogin {
		t.Errorf("not the defaults: %+v, %v", cfg.Tokens, cfg.WithoutLogin)
	}
	if cfg.Login == nil || cfg.Login.Session.Duration != time.Hour || cfg.Login.Secret != "" {
		t.Errorf("login: %+v", cfg.Login)
	}
	if len(cfg.Policy.Rules) != 6 || cfg.Policy.TimeZone.String() != "Asia/Karachi" ||
		cfg.Tokens.GroupsClaim != tokens.GroupsClaim || !slices.Equal(cfg.Login.Scopes, []string{"groups"}) {
		t.Errorf("policy: %+v", cfg.Policy)
	}
}

// The rules of the example do what its tests say. This is also a test for the command in CI.
func TestTheRulesOfTheExample(t *testing.T) {
	cfg, err := Load("../../examples/zerogate.json")
	if err != nil {
		t.Fatal(err)
	}
	tests, err := os.Open("../../examples/policy-tests.json")
	if err != nil {
		t.Fatal(err)
	}
	defer tests.Close()
	var out strings.Builder
	if problems, err := cfg.Policy.Test(cfg.Hosts(), tests, &out); problems != 0 || err != nil {
		t.Errorf("%d problems, error %v\n%s", problems, err, &out)
	}
}

func TestPolicy(t *testing.T) {
	parse := func(more string) error {
		_, err := Parse(strings.NewReader(`{"routes": [` + route + `], ` + goodTokens + more + `}`))
		return err
	}
	rule := func(text string) string { return `, "policy": {"rules": [{"name": "a", ` + text + `}]}` }
	if err := parse(rule(`"effect": "deny", "groups": ["staff"], "hosts": ["wiki.example.com"]`)); err != nil {
		t.Error(err)
	}
	for _, test := range []struct{ more, want string }{
		// Who forgets the rules gets an error, and not an open gate.
		{``, "policy: rules: there must be at least one"},
		{`, "policy": null`, "policy: rules: there must be at least one"},
		{`, "policy": {"rules": []}`, "policy: rules: there must be at least one"},
		{`, "policy": {"rule": []}`, `unknown object member name "rule"`},
		{rule(`"effect": "allow", "users": ["*"], "hosts": ["*"], "path": ["/x"]`), `unknown object member name "path"`},
		{rule(`"effect": "allow", "users": ["*"], "hosts": ["shop.example.com"]`), "policy: rules[0]: hosts[0]"},
		{rule(`"effect": "allow", "users": [], "hosts": ["*"]`), "an empty list"},
	} {
		if err := parse(test.more); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s:\n got %v\nwant %s", test.more, err, test.want)
		}
	}
	_, err := Parse(strings.NewReader(`{` + open + `"routes": [` + route + `], ` + rules + `}`))
	if err == nil || !strings.Contains(err.Error(), "what is right?") {
		t.Errorf("without_login and rules: %v", err)
	}
}

func TestDefaults(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`{` + open + `"routes": [` + route + `], "timeouts": {"answer": "1500ms"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:8600" {
		t.Errorf("listen: %s", cfg.Listen)
	}
	if cfg.Limits != (Limits{HeaderBytes: 16384, HeaderCount: 100, BodyBytes: 10485760,
		Connections: 5000, ConnectionsPerAddress: 500}) {
		t.Errorf("limits: %+v", cfg.Limits)
	}
	if cfg.RateLimits != (RateLimits{User: Rate{3000, 500, 50}, Stranger: Rate{300, 100, 50}}) ||
		cfg.Breaker != (Breaker{Clients: 3, Pause: Duration{10 * time.Second}}) {
		t.Errorf("rate_limits: %+v, breaker: %+v", cfg.RateLimits, cfg.Breaker)
	}
	// One timeout in the file does not switch off the others.
	want := Timeouts{
		Header:  Duration{5 * time.Second},
		Connect: Duration{5 * time.Second},
		Answer:  Duration{1500 * time.Millisecond},
		Total:   Duration{time.Minute},
		Idle:    Duration{time.Minute},
	}
	if cfg.Timeouts != want {
		t.Errorf("timeouts: %+v", cfg.Timeouts)
	}
}

func TestGoodSettings(t *testing.T) {
	shortest := `{` + open + `"routes": [` + route + `]}`
	label := strings.Repeat("a", 63) + "."
	longest := strings.Repeat(label, 3) + strings.Repeat("a", 61) // 253 letters, the limit of the DNS
	for _, text := range []string{
		shortest + strings.Repeat(" ", 1<<20-len(shortest)),
		`{` + open + `"routes": [{"host": "` + longest + `", "upstream": "http://127.0.0.1"}]}`,
		`{` + open + `"listen": "[::1]:8600", "routes": [` + route + `]}`,
		`{` + open + `"listen": "127.0.0.2:0", "routes": [` + route + `]}`,
		`{` + open + `"routes": [{"host": "localhost", "upstream": "https://wiki.internal.example/"}]}`,
		`{` + open + `"routes": [{"host": "a.b-c.example", "upstream": "http://[::1]:9001"}]}`,
		`{` + open + `"routes": [` + route + `], "remove_headers": ["x-company-user", "x-company-"]}`,
		`{` + open + `"routes": [` + route + `], "timeouts": {"answer": "60s", "connect": "60s"}}`,
		`{` + open + `"routes": [` + route + `], "timeouts": {"total": "1h"}}`,
		`{` + open + `"routes": [` + route + `], "limits": {"header_bytes": 1024, "header_count": 10, "body_bytes": 1}}`,
		`{` + open + `"routes": [` + route + `], "limits": {"header_bytes": 1048576, "header_count": 1000}}`,
		`{` + open + `"routes": [` + route + `], "limits": {"connections": 1, "connections_per_address": 1}}`,
		`{` + open + `"routes": [` + route + `], "limits": {"connections": 1000000, "connections_per_address": 1000000}}`,
		`{` + open + `"routes": [` + route + `], "rate_limits": {"user": {"per_minute": 1, "burst": 60, "at_once": 1}}}`,
		`{` + open + `"routes": [` + route + `], "rate_limits": {"user": {"per_minute": 1000000, "burst": 1, "at_once": 1000000}}}`,
		`{` + open + `"routes": [` + route + `], "rate_limits": {"stranger": {"per_minute": 1000000, "burst": 1000000}}}`,
		`{` + open + `"routes": [` + route + `], "breaker": {"clients": 2, "pause": "1s"}}`,
		`{` + open + `"routes": [` + route + `], "breaker": {"clients": 1000, "pause": "1h"}}`,
	} {
		if _, err := Parse(strings.NewReader(text)); err != nil {
			t.Errorf("%.300s: %v", text, err)
		}
	}
}

func TestEveryMistakeIsAnError(t *testing.T) {
	withRoute := func(host, upstream string) string {
		return `{` + open + `"routes": [{"host": "` + host + `", "upstream": "` + upstream + `"}]}`
	}
	with := func(more string) string {
		return `{` + open + `"routes": [` + route + `], ` + more + `}`
	}
	const upstream = "http://127.0.0.1:9001"

	for _, test := range []struct{ text, want string }{
		// The form of the file.
		{``, "EOF"},
		{`{` + open + `"routes": [` + route + `]`, "EOF"},
		{`{` + open + `"routes": [` + route + `]} {}`, "after top-level value"},
		{with(`"lisen": "127.0.0.1:1"`), `unknown object member name "lisen"`},
		{with(`"Listen": "127.0.0.1:1"`), `unknown object member name "Listen"`},
		{with(`"limits": {"body": 5}`), `unknown object member name "body"`},
		{with(`"listen": "127.0.0.1:1", "listen": "127.0.0.1:2"`), `duplicate object member name "listen"`},
		{with(`"limits": {"body_bytes": "5"}`), "/limits/body_bytes"},
		{strings.Repeat(" ", 1<<20) + `{}`, "larger than 1048576 bytes"},

		// On the way from another computer, everybody could read the tokens.
		{with(`"listen": "0.0.0.0:8600"`), "without tls, only 127.0.0.1"},
		{with(`"listen": "[::]:8600"`), "without tls, only 127.0.0.1"},
		{with(`"listen": "192.0.2.1:8600"`), "without tls, only 127.0.0.1"},
		{with(`"listen": ":8600"`), "an address and a port"},
		{with(`"listen": "localhost:8600"`), "an address and a port"},
		{with(`"listen": "127.0.0.1"`), "an address and a port"},
		{with(`"listen": null`), "an address and a port"},

		// Routes.
		{`{` + open + `"routes": null}`, "at least one"},
		{`{` + open + `"routes": []}`, "at least one"},
		{`{` + open + `"routes": [` + route + `, ` + route + `]}`, `routes[1]: host: "wiki.example.com" is there twice`},
		{withRoute("", upstream), "routes[0]: host"},
		{withRoute("Wiki.example.com", upstream), "small letters"},
		{withRoute("wiki.example.com:80", upstream), "without a port"},
		{withRoute("wiki.example.com.", upstream), "small letters"},
		{withRoute("*.example.com", upstream), "small letters"},
		{withRoute("a..b", upstream), "small letters"},
		{withRoute("-a.example", upstream), "small letters"},
		{withRoute(strings.Repeat("a", 254), upstream), "small letters"},
		{`{` + open + `"routes": [{"host": "wiki.example.com"}]}`, "upstream: it is missing"},
		{`{` + open + `"routes": [{"host": "wiki.example.com", "upstream": null}]}`, "upstream: it is missing"},
		{withRoute("a", ""), "http:// or https://"},
		{withRoute("a", "127.0.0.1:9001"), "first path segment"},
		{withRoute("a", "ftp://127.0.0.1"), "http:// or https://"},
		{withRoute("a", "file:///etc/passwd"), "http:// or https://"},
		{withRoute("a", "http://"), "no host"},
		{withRoute("a", "http:wiki"), "no host"},
		{withRoute("a", "http://:9001"), "no host"},
		{withRoute("a", "http://a:0"), "not a port"},
		{withRoute("a", "http://a:65536"), "not a port"},
		{withRoute("a", "http://a:x"), "invalid port"},
		{withRoute("a", "http://a/app"), "no path"},
		{withRoute("a", "http://a/?x=1"), "no path"},
		{withRoute("a", "http://a?"), "no path"},
		{withRoute("a", "http://a/#x"), "'#'"},

		// More headers.
		{with(`"remove_headers": ["X-User"]`), `remove_headers[0]: "X-User"`},
		{with(`"remove_headers": ["x-a", "x_b"]`), `remove_headers[1]: "x_b"`},
		{with(`"remove_headers": ["-"]`), "remove_headers[0]"},
		{with(`"remove_headers": [""]`), "remove_headers[0]"},

		// Zero means "no limit" in net/http, so it must not come through.
		{with(`"limits": {"header_bytes": 0}`), "limits: header_bytes: 0"},
		{with(`"limits": {"header_bytes": 1023}`), "limits: header_bytes: 1023"},
		{with(`"limits": {"header_bytes": 1048577}`), "limits: header_bytes"},
		{with(`"limits": {"header_count": 9}`), "limits: header_count: 9"},
		{with(`"limits": {"header_count": 1001}`), "limits: header_count: 1001"},
		{with(`"limits": {"body_bytes": 0}`), "limits: body_bytes: 0"},
		{with(`"limits": {"connections": 0}`), "limits: connections: 0"},
		{with(`"limits": {"connections": 1000001}`), "limits: connections: 1000001"},
		{with(`"limits": {"connections_per_address": 0}`), "limits: connections_per_address: 0"},
		{with(`"limits": {"connections_per_address": 5001}`), "limits: connections_per_address: 5001 is not between 1 and connections (5000)"},
		{with(`"limits": null`), "limits: header_bytes: 0"},
		{with(`"rate_limits": null`), "rate_limits: user: per_minute: 0"},
		{with(`"rate_limits": {"users": {}}`), `unknown object member name "users"`},
		{with(`"rate_limits": {"user": null}`), "rate_limits: user: per_minute: 0"},
		{with(`"rate_limits": {"user": {"per_minute": 0}}`), "rate_limits: user: per_minute: 0"},
		{with(`"rate_limits": {"user": {"per_minute": 1000001}}`), "rate_limits: user: per_minute: 1000001"},
		{with(`"rate_limits": {"stranger": {"per_minute": 0.5}}`), "/rate_limits/stranger/per_minute"},
		{with(`"rate_limits": {"stranger": {"burst": -1}}`), "rate_limits: stranger: burst: -1"},
		{with(`"rate_limits": {"stranger": {"at_once": 0}}`), "rate_limits: stranger: at_once: 0"},
		{with(`"rate_limits": {"stranger": {"per_minute": 1, "burst": 61}}`), "burst: with 1 in a minute, 61 need 1h1m0s"},
		{with(`"breaker": null`), "breaker: clients: 0"},
		// With 1, one user with a slow page could close a service for everybody.
		{with(`"breaker": {"clients": 1}`), "breaker: clients: 1 is not between 2 and 1000"},
		{with(`"breaker": {"clients": 1001}`), "breaker: clients: 1001"},
		{with(`"breaker": {"pause": "999ms"}`), "breaker: pause: 999ms"},
		{with(`"breaker": {"pause": "1h1s"}`), "breaker: pause: 1h0m1s"},
		{with(`"timeouts": null`), "timeouts: header: 0s"},
		{with(`"timeouts": {"header": "0s"}`), "timeouts: header: 0s"},
		{with(`"timeouts": {"connect": "0s"}`), "timeouts: connect: 0s"},
		{with(`"timeouts": {"answer": "-1s"}`), "timeouts: answer: -1s"},
		{with(`"timeouts": {"total": "0s"}`), "timeouts: total: 0s"},
		{with(`"timeouts": {"idle": "0s"}`), "timeouts: idle: 0s"},
		{with(`"timeouts": {"idle": null}`), "timeouts: idle: 0s"},
		{with(`"timeouts": {"idle": "1h1s"}`), "timeouts: idle: 1h0m1s"},
		{with(`"timeouts": {"idle": "5"}`), "missing unit"},
		{with(`"timeouts": {"idle": 5}`), "/timeouts/idle"},
		{with(`"timeouts": {"answer": "61s"}`), "parts of total"},
		{with(`"timeouts": {"connect": "61s"}`), "parts of total"},
	} {
		_, err := Parse(strings.NewReader(test.text))
		short := test.text[max(0, len(test.text)-200):]
		if err == nil {
			t.Errorf("%s: there is no error", short)
		} else if !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s:\n got %v\nwant %s", short, err, test.want)
		}
	}
}

func TestAPasswordIsNotInTheMessage(t *testing.T) {
	const password = "hunter2"
	for _, address := range []string{"127.0.0.1:9001", "a:x"} {
		// Put together here, because secretsniff would find a whole URL with a password.
		upstream := "http://me:" + password + "@" + address
		_, err := Parse(strings.NewReader(`{` + open + `"routes": [{"host": "a", "upstream": "` + upstream + `"}]}`))
		if err == nil || strings.Contains(err.Error(), password) {
			t.Errorf("%s: %v", address, err)
		}
	}
}

func TestLoadSaysWhichFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte(`{"without_login": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		path: "at least one", path + ".missing": "no such file", t.TempDir(): "is a directory",
	} {
		_, err := Load(name)
		if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTLS(t *testing.T) {
	const (
		own    = `"tls": {"certificate": "a.pem", "key": "a.key"}`
		ask    = `"tls": {"certificate": "a.pem", "key": "a.key", "client_ca": "ca.pem"}`
		must   = `"tls": {"certificate": "a.pem", "key": "a.key", "client_ca": "ca.pem", "require_client_certificate": true}`
		all    = `"listen": "0.0.0.0:443"`
		device = `"policy": {"rules": [{"name": "a", "effect": "allow", "users": ["*"], "hosts": ["*"], "devices": ["*"]}]}`
		secure = `"routes": [{"host": "wiki.example.com", "upstream": "https://wiki.internal.example"}]`
		plain  = `"routes": [` + route + `]`
		nobody = `"without_login": true`
	)
	read := func(parts ...string) error {
		_, err := Parse(strings.NewReader(`{` + strings.Join(parts, ", ") + `}`))
		return err
	}
	for _, good := range [][]string{
		{plain, rules, goodTokens, own},
		{plain, rules, goodTokens, own, all},
		{plain, rules, goodTokens, must, all},
		{plain, device, goodTokens, ask, all},
		{plain, nobody, own},
		{plain, nobody, must, all},
		{plain, nobody, `"tls": null`, `"upstream_tls": null`},
		{secure, nobody, `"upstream_tls": {"ca": "ca.pem"}`},
		{secure, nobody, `"upstream_tls": {"certificate": "a.pem", "key": "a.key"}`},
		{`"routes": [` + route + `, {"host": "a", "upstream": "https://a"}]`, nobody, `"upstream_tls": {"ca": "ca.pem"}`},
	} {
		if err := read(good...); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, test := range []struct {
		parts []string
		want  string
	}{
		{[]string{plain, nobody, `"tls": {}`}, "tls: certificate, key: both must be there"},
		{[]string{plain, nobody, `"tls": {"certificate": "a"}`}, "tls: certificate, key: both must be there"},
		{[]string{plain, nobody, `"tls": {"key": "a"}`}, "tls: certificate, key: both must be there"},
		{[]string{plain, nobody, `"tls": {"certificate": "a", "key": "a", "ca": "x"}`}, `unknown object member name "ca"`},
		{[]string{plain, nobody, `"tls": {"certificate": "a", "key": "a", "require_client_certificate": true}`}, "tls: client_ca: it is missing"},

		// TLS is not a login. Here, the whole network would come in.
		{[]string{plain, nobody, own, all}, "everybody in the network could come in"},
		{[]string{plain, nobody, ask, all}, "everybody in the network could come in"},
		{[]string{plain, rules, goodTokens, all}, "without tls, only 127.0.0.1"},

		// It looks as if only known devices can come in, but it is not so.
		{[]string{plain, rules, goodTokens, ask}, "client_ca: this alone keeps nobody out"},
		{[]string{plain, nobody, ask}, "client_ca: this alone keeps nobody out"},
		{[]string{plain, device, goodTokens}, "policy: rules[0]: devices: without tls.client_ca"},
		{[]string{plain, device, goodTokens, own}, "policy: rules[0]: devices: without tls.client_ca"},

		{[]string{secure, nobody, `"upstream_tls": {}`}, "upstream_tls: certificate, ca: at least one"},
		{[]string{secure, nobody, `"upstream_tls": {"certificate": "a", "ca": "a"}`}, "upstream_tls: certificate, key: there is only one"},
		{[]string{secure, nobody, `"upstream_tls": {"key": "a", "ca": "a"}`}, "upstream_tls: certificate, key: there is only one"},
		{[]string{plain, nobody, `"upstream_tls": {"ca": "a"}`}, "no upstream begins with https://"},
	} {
		if err := read(test.parts...); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s:\n got %v\nwant %s", test.parts, err, test.want)
		}
	}
}

func TestTheExampleWithTLS(t *testing.T) {
	cfg, err := Load("../../examples/zerogate-tls.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLS.RequireClientCertificate || cfg.TLS.ClientCA == "" || cfg.UpstreamTLS.CA == "" {
		t.Errorf("tls: %+v, upstream_tls: %+v", cfg.TLS, cfg.UpstreamTLS)
	}
	tests, err := os.Open("../../examples/policy-tests-tls.json")
	if err != nil {
		t.Fatal(err)
	}
	defer tests.Close()
	var out strings.Builder
	if problems, err := cfg.Policy.Test(cfg.Hosts(), tests, &out); problems != 0 || err != nil {
		t.Errorf("%d problems, error %v\n%s", problems, err, &out)
	}
}

// The settings for the container are a second copy, with other addresses and files. The rules must not drift apart.
func TestTheExampleForTheContainer(t *testing.T) {
	cfg, err := Load("../../examples/zerogate-container.json")
	if err != nil {
		t.Fatal(err)
	}
	other, err := Load("../../examples/zerogate-tls.json")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.Policy, other.Policy) || !reflect.DeepEqual(cfg.Tokens, other.Tokens) ||
		!reflect.DeepEqual(cfg.Login, other.Login) || !slices.Equal(cfg.Hosts(), other.Hosts()) {
		t.Errorf("%+v\nis not the same as\n%+v", cfg, other)
	}
	if cfg.Listen != "0.0.0.0:8443" || cfg.TLS == nil || cfg.UpstreamTLS == nil {
		t.Errorf("listen: %q, tls: %+v, upstream_tls: %+v", cfg.Listen, cfg.TLS, cfg.UpstreamTLS)
	}
}

func TestIsSafe(t *testing.T) {
	for address, want := range map[string]bool{
		"https://192.0.2.1": true, "http://127.0.0.1:1": true, "http://[::1]": true, "http://127.9.9.9": true,
		"http://192.0.2.1": false, "http://wiki": false, "http://localhost": false, "http://127.0.0.1.example.com": false,
	} {
		var u URL
		if err := u.UnmarshalText([]byte(address)); err != nil || u.IsSafe() != want {
			t.Errorf("%s: %v, error %v", address, !want, err)
		}
	}
}

func TestValidPort(t *testing.T) {
	for port, want := range map[string]bool{
		"1": true, "80": true, "65535": true,
		"": false, "0": false, "65536": false, "+80": false, "-1": false, " 80": false,
		"8o": false, "0x50": false, "1_0": false, "٣": false, "99999999999999999999": false,
	} {
		if ValidPort(port) != want {
			t.Errorf("%q: %v", port, !want)
		}
	}
}

func TestTokens(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`{` + rules + `, "routes": [` + route + `], "tokens": {
		"issuer": "https://login.example.com", "audience": "zerogate",
		"keys_url": "https://login.example.com/keys?v=2", "algorithms": ["ES256"], "refresh": "1m",
		"groups_claim": "roles"}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.Tokens
	// The list in the file replaces the default, and does not only add to it.
	if !slices.Equal(got.Algorithms, []string{"ES256"}) {
		t.Errorf("algorithms: %q", got.Algorithms)
	}
	if got.Issuer != "https://login.example.com" || got.Audience != "zerogate" || cfg.WithoutLogin ||
		got.KeysURL.String() != "https://login.example.com/keys?v=2" ||
		got.Refresh.Duration != time.Minute || got.StaleAfter.Duration != time.Hour || got.GroupsClaim != "roles" {
		t.Errorf("tokens: %+v", got)
	}
}

// A gate that lets everybody in must never be an accident.
func TestNobodyForgetsTheLogin(t *testing.T) {
	const (
		issuer   = `"issuer": "https://login.example.com"`
		audience = `"audience": "zerogate"`
		keys     = `"keys_url": "https://login.example.com/keys"`
		all      = issuer + ", " + audience + ", " + keys
	)
	parse := func(more string) error {
		_, err := Parse(strings.NewReader(`{"routes": [` + route + `]` + more + `}`))
		return err
	}
	tokens := func(text string) string { return `, "tokens": {` + text + `}` }

	for _, more := range []string{
		tokens(all),
		tokens(all) + `, "without_login": false`,
		tokens(all + `, "refresh": "1h", "stale_after": "24h"`),
		tokens(all + `, "refresh": "1m", "stale_after": "61s"`),
		tokens(issuer + ", " + audience + `, "keys_url": "http://127.0.0.1:9100/keys"`),
		tokens(issuer + ", " + audience + `, "keys_url": "http://[::1]:9100/keys"`),
	} {
		if err := parse(", " + rules + more); err != nil {
			t.Errorf("%s: %v", more, err)
		}
	}
	for _, test := range []struct{ more, want string }{
		{``, "tokens: issuer: it is missing"},
		{`, "without_login": false`, "tokens: issuer: it is missing"},
		{`, "without_login": null`, "tokens: issuer: it is missing"},
		{`, "without_login": "yes"`, "/without_login"},
		{`, "tokens": null`, "tokens: issuer: it is missing"},
		{tokens(audience + ", " + keys), "issuer: it is missing"},
		{tokens(issuer + ", " + keys), "audience: it is missing"},
		{tokens(issuer + ", " + audience), "keys_url: it is missing"},
		{tokens(all) + `, "without_login": true`, "what is right?"},
		{tokens(issuer) + `, "without_login": true`, "what is right?"},
		{tokens(audience) + `, "without_login": true`, "what is right?"},
		{tokens(keys) + `, "without_login": true`, "what is right?"},
		{tokens(all + `, "key": "x"`), `unknown object member name "key"`},

		// Who can change the keys on their way can be everybody.
		{tokens(issuer + ", " + audience + `, "keys_url": "http://login.example.com/keys"`), "only possible for 127.0.0.1"},
		{tokens(issuer + ", " + audience + `, "keys_url": "http://192.0.2.1/keys"`), "only possible for 127.0.0.1"},
		{tokens(issuer + ", " + audience + `, "keys_url": "http://localhost/keys"`), "only possible for 127.0.0.1"},
		{tokens(issuer + ", " + audience + `, "keys_url": "http://127.0.0.1.evil.example/"`), "only possible for 127.0.0.1"},
		{tokens(issuer + ", " + audience + `, "keys_url": "file:///etc/keys"`), "http:// or https://"},
		{tokens(issuer + ", " + audience + `, "keys_url": "https://a/keys#x"`), "'#'"},

		// With these, the gate would need the secret of the provider, or nothing at all.
		{tokens(all + `, "algorithms": ["none"]`), `algorithms[0]: "none" is not one of RS256, ES256, EdDSA`},
		{tokens(all + `, "algorithms": ["RS256", "HS256"]`), `algorithms[1]: "HS256"`},
		{tokens(all + `, "algorithms": ["rs256"]`), `algorithms[0]: "rs256"`},
		{tokens(all + `, "algorithms": []`), "at least one"},
		{tokens(all + `, "algorithms": null`), "at least one"},

		{tokens(all + `, "groups_claim": ""`), "groups_claim: it is empty"},
		{tokens(all + `, "groups_claim": null`), "groups_claim: it is empty"},
		{tokens(all + `, "refresh": "59s"`), "refresh: 59s"},
		{tokens(all + `, "refresh": "61m"`), "refresh: 1h1m0s"},
		{tokens(all + `, "stale_after": "5m"`), "stale_after: 5m0s is not between refresh"},
		{tokens(all + `, "stale_after": "0s"`), "stale_after: 0s"},
		{tokens(all + `, "stale_after": "24h1s"`), "stale_after: 24h0m1s"},
	} {
		if err := parse(test.more); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s:\n got %v\nwant %s", test.more, err, test.want)
		}
	}
}

const (
	goodTokens = `"tokens": {"issuer": "https://login.example.com", "audience": "zerogate",
		"keys_url": "https://login.example.com/keys"}`
	client    = `"client_id": "gate"`
	authorize = `"authorize_url": "https://login.example.com/authorize?tenant=7"`
	tokenURL  = `"token_url": "http://127.0.0.1:9100/token"`
	length    = `"session": "1h"`
)

func parseLogin(parts ...string) (Config, error) {
	return Parse(strings.NewReader(withLogin(parts...)))
}

func withLogin(parts ...string) string {
	return `{` + rules + `, "routes": [` + route + `], ` + goodTokens + `, "login": {` + strings.Join(parts, ", ") + `}}`
}

func TestLogin(t *testing.T) {
	cfg, err := parseLogin(client, authorize, tokenURL, length)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Login; got.ClientID != "gate" || got.Session.Duration != time.Hour || got.Secret != "" ||
		got.AuthorizeURL.String() != "https://login.example.com/authorize?tenant=7" ||
		got.TokenURL.String() != "http://127.0.0.1:9100/token" {
		t.Errorf("login: %+v", got)
	}
	for _, good := range []string{`"session": "1m"`, `"session": "24h"`, length + `, "scopes": []`,
		length + `, "scopes": ["groups", "https://example.com/groups.read", "!#~"]`} {
		if _, err := parseLogin(client, authorize, tokenURL, good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	// Without it, only programs with a token can come in.
	cfg, err = Parse(strings.NewReader(`{` + rules + `, "routes": [` + route + `], ` + goodTokens + `, "login": null}`))
	if err != nil || cfg.Login != nil {
		t.Errorf("login: %+v, error %v", cfg.Login, err)
	}

	for _, test := range []struct {
		parts []string
		want  string
	}{
		{nil, "login: client_id: it is missing"},
		{[]string{authorize, tokenURL, length}, "login: client_id: it is missing"},
		{[]string{client, tokenURL, length}, "login: authorize_url: it is missing"},
		{[]string{client, authorize, length}, "login: token_url: it is missing"},
		{[]string{client, authorize, tokenURL}, "login: session: 0s is not between 1m0s and 24h0m0s"},
		{[]string{client, authorize, tokenURL, `"session": "59s"`}, "login: session: 59s"},
		{[]string{client, authorize, tokenURL, `"session": "24h1s"`}, "login: session: 24h0m1s"},
		{[]string{client, authorize, tokenURL, `"session": "-1h"`}, "login: session: -1h"},
		{[]string{client, authorize, tokenURL, length, `"scopes": ["groups", "a b"]`}, `login: scopes[1]: "a b"`},
		{[]string{client, authorize, tokenURL, length, `"scopes": [""]`}, `login: scopes[0]: ""`},
		{[]string{client, authorize, tokenURL, length, `"scopes": ["a\"b"]`}, `login: scopes[0]: "a\"b"`},
		{[]string{client, authorize, tokenURL, length, `"scopes": ["a\\b"]`}, "login: scopes[0]"},
		{[]string{client, authorize, tokenURL, length, `"scopes": ["é"]`}, "login: scopes[0]"},
		// A password in the settings would sooner or later be in Git.
		{[]string{client, authorize, tokenURL, length, `"secret": "x"`}, `unknown object member name "secret"`},
		{[]string{client, authorize, tokenURL, length, `"Secret": "x"`}, `unknown object member name "Secret"`},
		// Somebody on the way could read the password, or the code.
		{[]string{client, `"authorize_url": "http://login.example.com/"`, tokenURL, length}, "authorize_url: \"http://login.example.com/\": http://"},
		{[]string{client, authorize, `"token_url": "http://192.0.2.1/"`, length}, "token_url: \"http://192.0.2.1/\": http://"},
		{[]string{client, `"authorize_url": "javascript:alert(1)"`, tokenURL, length}, "http:// or https://"},
		{[]string{client, `"authorize_url": "https://a/#x"`, tokenURL, length}, "'#'"},
	} {
		if _, err := parseLogin(test.parts...); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s:\n got %v\nwant %s", test.parts, err, test.want)
		}
	}
	_, err = Parse(strings.NewReader(`{` + open + `"routes": [` + route + `], "login": {` + client + `}}`))
	if err == nil || !strings.Contains(err.Error(), "what is right?") {
		t.Errorf("without_login and a login: %v", err)
	}
}

func TestTheSecretFile(t *testing.T) {
	dir := t.TempDir()
	write := func(text string, mode os.FileMode) string {
		path := filepath.Join(dir, "secret")
		os.Remove(path)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil { // WriteFile obeys the umask, and this does not
			t.Fatal(err)
		}
		return path
	}
	try := func(path string) (string, error) {
		settings := filepath.Join(dir, "zerogate.json")
		text := withLogin(client, authorize, tokenURL, length, `"secret_file": "`+path+`"`)
		if err := os.WriteFile(settings, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		// Who only tests the rules does not need the secret, and does not get it.
		if cfg, err := LoadWithoutSecret(settings); err != nil {
			t.Errorf("without the secret: %v", err)
		} else if cfg.Login.Secret != "" {
			t.Error("the secret was read, but nobody needs it")
		}
		cfg, err := Load(settings)
		if err != nil {
			if cfg.Login != nil || !strings.Contains(err.Error(), settings) {
				t.Errorf("there is an error and a login: %v", err)
			}
			return "", err
		}
		return cfg.Login.Secret, nil
	}
	long := strings.Repeat("x", 4096)
	for text, want := range map[string]string{
		"a b:%2F~": "a b:%2F~", "abc\n": "abc", "abc\r\n": "abc", " abc ": " abc ", long: long,
	} {
		for _, mode := range []os.FileMode{0o600, 0o400} {
			if got, err := try(write(text, mode)); got != want || err != nil {
				t.Errorf("%.20q: %.20q, error %v", text, got, err)
			}
		}
	}
	for _, text := range []string{"", "\n", "hunter2\nhunter3", "hunter2\x00", "hunter2é", "\ufeffhunter2", long + "x"} {
		got, err := try(write(text, 0o600))
		if err == nil || !strings.Contains(err.Error(), "login: secret_file: ") || got != "" {
			t.Errorf("%.20q: %.20q, error %v", text, got, err)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the secret is in the message: %v", err)
		}
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o602, 0o601, 0o644, 0o666} {
		if _, err := try(write("abc", mode)); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("%o: %v", mode, err)
		}
	}
	if _, err := try(filepath.Join(dir, "missing")); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("missing: %v", err)
	}
}

func TestAuditAndMetrics(t *testing.T) {
	parse := func(more string) (Config, error) {
		return Parse(strings.NewReader(`{` + open + `"routes": [` + route + `]` + more + `}`))
	}
	cfg, err := parse("")
	if err != nil || cfg.Audit != nil || cfg.Metrics != nil {
		t.Errorf("error %v, audit %v, metrics %v", err, cfg.Audit, cfg.Metrics)
	}
	cfg, err = parse(`, "audit": {"log": "a.log", "state": "a.state"}, "metrics": {"listen": "[::1]:8601"}`)
	if err != nil || *cfg.Audit != (Audit{"a.log", "a.state"}) || cfg.Metrics.Listen != "[::1]:8601" {
		t.Errorf("error %v, audit %v, metrics %v", err, cfg.Audit, cfg.Metrics)
	}
	for _, test := range []struct{ more, want string }{
		{`, "audit": {}`, "audit: log, state: there must be two files"},
		{`, "audit": {"log": "a.log"}`, "audit: log, state: there must be two files"},
		{`, "audit": {"state": "a.state"}`, "audit: log, state: there must be two files"},
		{`, "audit": {"log": "a", "state": "a"}`, "audit: log, state: there must be two files"},
		{`, "audit": {"log": "a", "state": "b", "key": "c"}`, `unknown object member name "key"`},
		{`, "metrics": {}`, `metrics: listen: "": this must be an address and a port`},
		{`, "metrics": {"listen": "localhost:8601"}`, "metrics: listen: \"localhost:8601\": this must be an address"},
		{`, "metrics": {"listen": "0.0.0.0:8601"}`, "metrics: listen: \"0.0.0.0:8601\": only 127.0.0.1 or [::1] is possible"},
		{`, "metrics": {"listen": "192.0.2.1:8601"}`, "only 127.0.0.1 or [::1] is possible"},
	} {
		if _, err := parse(test.more); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s:\n got %v\nwant %s", test.more, err, test.want)
		}
	}
}

// Who wants to know which settings a line in the log is about calls sha256sum.
func TestDigest(t *testing.T) {
	text := `{` + open + `"routes": [` + route + `]}`
	cfg, err := Parse(strings.NewReader(text))
	if err != nil || cfg.Digest != fmt.Sprintf("%x", sha256.Sum256([]byte(text))) {
		t.Errorf("error %v, digest %q", err, cfg.Digest)
	}
	if other, err := Parse(strings.NewReader(text + " ")); err != nil || other.Digest == cfg.Digest {
		t.Errorf("error %v, digest %q", err, other.Digest)
	}
}
