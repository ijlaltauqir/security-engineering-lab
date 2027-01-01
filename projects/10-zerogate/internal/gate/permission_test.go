package gate

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

// someRules are for the tests here. The staff may do everything, but not in /admin.
func someRules(cfg *config.Config) {
	cfg.Policy.Rules = []policy.Rule{
		{Name: "no admin pages", Effect: "deny", Users: []string{"*"}, Hosts: []string{"*"}, Paths: []string{"/admin"}},
		{Name: "staff", Effect: "allow", Groups: []string{"staff"}, Hosts: []string{host}},
	}
}

func startWithRules(t *testing.T, upstream http.Handler) (testGate, *fakeidp.Provider) {
	t.Helper()
	return startWithPages(t, upstream, someRules)
}

func inGroups(names ...string) map[string]any {
	return map[string]any{"groups": names}
}

func TestTheRulesDecide(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithRules(t, upstream)
	for i, test := range []struct {
		line   string
		claims map[string]any
		want   logLine
		text   string
	}{
		{"GET /wiki", inGroups("staff"), logLine{Status: 200, Rule: "staff"}, "hello"},
		{"GET /wiki", inGroups("x", "staff"), logLine{Status: 200, Rule: "staff"}, "hello"},
		{"GET /admin", inGroups("staff"), logLine{Status: 403, Rule: "no admin pages",
			Problem: `the rule "no admin pages" forbids this`}, "zerogate: you may not do this"},
		{"GET /wiki", inGroups("Staff"), logLine{Status: 403, Problem: "no rule allows this"}, "zerogate: you may not do this"},
		{"GET /wiki", nil, logLine{Status: 403, Problem: "no rule allows this, and the provider does not say the groups"},
			"zerogate: you may not do this"},
		{"GET /x/../admin", inGroups("staff"), logLine{Status: 400,
			Problem: `the path "/x/../admin" is not clear: there is a '.' or '..' in it`}, "zerogate: the path or the method is not clear"},
		{"post /wiki", inGroups("staff"), logLine{Status: 400,
			Problem: `the method "post" is not one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS`},
			"zerogate: the path or the method is not clear"},
		// He may not do this, so he also does not learn something about the size.
		{"POST /admin", inGroups("staff"), logLine{Status: 403, Rule: "no admin pages",
			Problem: `the rule "no admin pages" forbids this`}, "zerogate: you may not do this"},
	} {
		answer, body := gate.send(lines(test.line+" HTTP/1.1", "Host: "+host, bearer(provider.Token("alice", test.claims)),
			"Content-Length: "+map[bool]string{true: "99999999", false: "0"}[strings.HasPrefix(test.line, "POST")], "", ""))
		line := gate.requests(i + 1)[i]
		if answer.StatusCode != test.want.Status || line.Status != test.want.Status || line.Rule != test.want.Rule ||
			line.Problem != test.want.Problem || line.User != "alice" {
			t.Errorf("%s: status %d, the log says %+v", test.line, answer.StatusCode, line)
		}
		if (line.Level == "INFO") != (test.want.Problem == "") {
			t.Errorf("%s: the level is %s", test.line, line.Level)
		}
		// The client does not learn the rule.
		want := test.text
		if answer.StatusCode != 200 {
			want += " (request " + line.ID + ")\n"
		}
		if body != want {
			t.Errorf("%s: the client got %q", test.line, body)
		}
	}
	if len(upstream.all()) != 2 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
}

// The rules of a config without rules. Config refuses this, but the gate must not depend on it.
func TestWithoutRulesEverythingIsForbidden(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithPages(t, upstream, func(cfg *config.Config) { cfg.Policy = policy.Policy{} })
	if answer, _ := gate.send(get(bearer(provider.Token("alice", nil)))); answer.StatusCode != 403 || len(upstream.all()) != 0 {
		t.Errorf("status %d, and %d requests came through", answer.StatusCode, len(upstream.all()))
	}
}

// Each request on a connection is asked again, and who is not logged in learns nothing about the rules.
func TestTheRulesComeAfterTheLogin(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithRules(t, upstream)
	for _, path := range []string{"/admin", "/wiki", "/x/../admin"} {
		answer, _ := gate.send(lines("GET "+path+" HTTP/1.1", "Host: "+host, "", ""))
		if answer.StatusCode != 401 {
			t.Errorf("%s: status %d", path, answer.StatusCode)
		}
	}
	request := func(path string) string {
		return lines("GET "+path+" HTTP/1.1", "Host: "+host, bearer(provider.Token("alice", inGroups("staff"))), "", "")
	}
	gate.send(request("/wiki") + request("/admin") + request("/wiki"))
	log := gate.requests(6)[3:]
	if log[0].Status != 200 || log[1].Status != 403 || log[2].Status != 200 || len(upstream.all()) != 2 {
		t.Errorf("the log says %+v", log)
	}
}

// In a browser, the groups come from the session.
func TestTheRulesKnowTheSession(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithPages(t, upstream, func(cfg *config.Config) {
		someRules(cfg)
		cfg.Login.Scopes = []string{"groups"}
	})
	staff, _ := gate.logIn(provider, "alice&groups=staff", "/")
	other, _ := gate.logIn(provider, "bob&groups=other", "/")
	for _, test := range []struct {
		cookie, path string
		status       int
	}{
		{staff, "/wiki", 200}, {staff, "/admin", 403}, {other, "/wiki", 403},
		// Who may do nothing must still be able to log out, and be somebody else.
		{other, "/.zerogate/logout", 200},
	} {
		answer, _ := gate.send(lines("GET "+test.path+" HTTP/1.1", "Host: "+host, page, "Cookie: "+test.cookie, "", ""))
		if answer.StatusCode != test.status || answer.Header.Get("Location") != "" {
			t.Errorf("%s: status %d, %q", test.path, answer.StatusCode, answer.Header)
		}
	}
	if len(upstream.all()) != 1 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
}

// The address is from the connection, and not from what somebody writes into a header.
func TestTheNetworkIsNotFromAHeader(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithPages(t, upstream, func(cfg *config.Config) {
		rule := policy.Rule{Name: "office", Effect: "allow", Users: []string{"*"}, Hosts: []string{"*"}}
		if err := rule.Networks.UnmarshalJSON([]byte(`["192.0.2.0/24"]`)); err != nil {
			t.Fatal(err)
		}
		cfg.Policy.Rules = []policy.Rule{rule}
	})
	answer, _ := gate.send(get(bearer(provider.Token("alice", nil)), "X-Forwarded-For: 192.0.2.7",
		"X-Real-IP: 192.0.2.7", "Forwarded: for=192.0.2.7"))
	if answer.StatusCode != 403 || len(upstream.all()) != 0 {
		t.Errorf("status %d, and %d requests came through", answer.StatusCode, len(upstream.all()))
	}
}

// This is the most important question for a rule about a path: does the upstream see the same path as the
// rules? Here, each request that comes through is checked again, as the upstream got it.
func TestNobodyComesAroundThePath(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithRules(t, upstream)
	token := bearer(provider.Token("alice", inGroups("staff")))
	for target, want := range map[string]int{
		"/admin": 403, "/admin/": 403, "/admin/users": 403, "/admin?x=1": 403, "/admin?": 403,
		"/%61dmin": 403, "/%61%64%6d%69%6e/users": 403, "/ADMIN": 403, "/Admin/users": 403,
		"http://" + host + "/admin":              403, // the long form, as for a normal proxy
		"http://shop.example.com/wiki":           421,
		"http://user@" + host + "/admin":         403,
		"/./admin":                               400,
		"/wiki/../admin":                         400,
		"/wiki/%2e%2e/admin":                     400,
		"/wiki/%2E./admin":                       400,
		"/wiki/..%2fadmin":                       400,
		"/wiki%2F..%2Fadmin":                     400,
		"//admin":                                400,
		"/wiki//admin":                           400,
		"/%2fadmin":                              400,
		"/%2Fadmin":                              400,
		`/wiki/..\admin`:                         400,
		"/wiki/..%5cadmin":                       400,
		`/\admin`:                                400,
		"/admin;x=1/users":                       400,
		"/admin%3bx":                             400,
		"/wiki/..;/admin":                        400,
		"/%2561dmin":                             400,
		"/wiki/%252e%252e/admin":                 400,
		"/admin%00.html":                         400,
		"/admin%0a":                              400,
		"/wiki/%c0%ae%c0%ae/admin":               400, // '.' in a wrong form of UTF-8
		"*":                                      400,
		"http://" + host:                         400,
		"http:admin/users":                       400, // the upstream would get "GET admin/users"
		"admin":                                  400, // net/http refuses this itself
		"/administrator":                         200,
		"/wiki/admin":                            200,
		"/wiki?path=/admin/../%2f":               200,
		"/caf%C3%A9/100%25":                      200,
		"/wiki/What_is_this%3F":                  200,
		"/wiki/a.b..c/...":                       200,
		"http://" + host + "/wiki":               200,
		"HTTP://" + strings.ToUpper(host) + "/x": 200,
	} {
		before := len(upstream.all())
		answer, body := gate.send(lines("GET "+target+" HTTP/1.1", "Host: "+host, token, "", ""))
		if answer.StatusCode != want {
			t.Errorf("%s: status %d, and not %d: %s", target, answer.StatusCode, want, body)
		}
		all := upstream.all()
		if (len(all) > before) != (want == 200) {
			t.Errorf("%s: %d requests came through", target, len(all)-before)
		}
		if len(all) > before {
			got := all[len(all)-1]
			if path := strings.ToLower(got.URL.Path); path == "/admin" || strings.HasPrefix(path, "/admin/") {
				t.Errorf("%s: the upstream got %s", target, got.RequestURI)
			}
		}
	}
}

// Each pair of bytes in the middle of a path, as it is and with '%'. What comes through must be the same
// path for the gate and for the upstream, and have nothing in it that a program could read differently.
func TestThePathIsTheSameForTheUpstream(t *testing.T) {
	type got struct{ raw, path string }
	seen := make(chan got, 1)
	gate, provider := startWithRules(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- got{r.RequestURI, r.URL.Path}
	}))
	token := bearer(provider.Token("alice", inGroups("staff")))
	through := 0
	for _, first := range `/.;\%aA"é` {
		for second := range 256 {
			for _, middle := range []string{
				string(first) + string([]byte{byte(second)}),
				fmt.Sprintf("%c%%%02x", first, second),
				fmt.Sprintf("%%%02X%%%02x", byte(first), second),
			} {
				target := "/wiki/" + middle + "/x"
				if strings.ContainsAny(target, " \r\n") {
					continue // these end the line, so it is not one path any more
				}
				answer, _ := gate.send(lines("GET "+target+" HTTP/1.1", "Host: "+host, token, "", ""))
				if answer.StatusCode != 200 {
					if answer.StatusCode != 400 {
						t.Errorf("%q: status %d", target, answer.StatusCode)
					}
					continue
				}
				through++
				upstream := <-seen
				sent, err := url.ParseRequestURI(target)
				if err != nil || upstream.path != sent.Path {
					t.Errorf("%q: the upstream sees %q", target, upstream.path)
				}
				for _, trick := range []string{"//", "/./", "/../", ";", `\`, "\x00", "\n"} {
					if strings.Contains(upstream.path, trick) {
						t.Errorf("%q: the upstream got %q, and there is %q in it", target, upstream.raw, trick)
					}
				}
				if strings.Contains(strings.ToLower(upstream.raw), "%2f") {
					t.Errorf("%q: the upstream got %q", target, upstream.raw)
				}
			}
		}
	}
	if through < 1000 {
		t.Errorf("only %d paths came through, so this test shows nothing", through)
	}
}
