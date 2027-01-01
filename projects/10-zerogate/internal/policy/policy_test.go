package policy

import (
	"encoding/json/v2"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

var hosts = []string{"wiki", "shop"}

// parse makes rules of their text in the settings, with all checks.
func parse(t *testing.T, rules ...string) Policy {
	t.Helper()
	p, err := read(`{"time_zone": "Asia/Karachi", "rules": [` + strings.Join(rules, ", ") + `]}`)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func read(text string) (p Policy, err error) {
	if err := json.Unmarshal([]byte(text), &p, json.RejectUnknownMembers(true)); err != nil {
		return p, err
	}
	return p, p.Check(hosts)
}

// usual is a request of Alice on a Monday, and the change makes another one of it.
func usual(change func(*Request)) Request {
	r := Request{
		Person: Person{User: "alice", Groups: []string{"staff"}},
		Host:   "wiki", Method: "GET", URL: &url.URL{Path: "/docs/start"},
		From: netip.MustParseAddr("192.0.2.7"),
		At:   time.Date(2027, 1, 4, 5, 0, 0, 0, time.UTC), // 10:00 in Karachi
	}
	if change != nil {
		change(&r)
	}
	return r
}

const (
	everybody = `"users": ["*"], "hosts": ["*"]`
	allowAll  = `{"name": "all", "effect": "allow", ` + everybody + `}`
)

func TestWhatNoRuleAllowsIsForbidden(t *testing.T) {
	no := Decision{Reason: "no rule allows this"}
	if got := (Policy{}).Decide(usual(nil)); got != no {
		t.Errorf("without rules: %+v", got)
	}
	if (Decision{}).Allowed {
		t.Error("an empty decision is a yes")
	}
	p := parse(t, `{"name": "bob", "effect": "allow", "users": ["bob"], "hosts": ["*"]}`,
		`{"name": "not bob", "effect": "deny", "users": ["bob"], "hosts": ["*"]}`)
	if got := p.Decide(usual(nil)); got != no {
		t.Errorf("no rule fits: %+v", got)
	}
	// An effect that nobody knows is no permission, also if Check has not seen it.
	p = parse(t, allowAll)
	p.Rules[0].Effect = "Allow"
	if got := p.Decide(usual(nil)); got.Allowed {
		t.Errorf("an unknown effect: %+v", got)
	}
}

func TestTheFirstRuleThatFitsDecides(t *testing.T) {
	const (
		yes = `{"name": "yes", "effect": "allow", "users": ["alice"], "hosts": ["*"]}`
		no  = `{"name": "no", "effect": "deny", "groups": ["staff"], "hosts": ["*"]}`
		bob = `{"name": "bob", "effect": "deny", "users": ["bob"], "hosts": ["*"]}`
	)
	for _, test := range []struct {
		rules []string
		want  Decision
	}{
		{[]string{bob, yes, no}, Decision{Allowed: true, Rule: "yes", Reason: `the rule "yes" allows this`}},
		{[]string{bob, no, yes}, Decision{Rule: "no", Reason: `the rule "no" forbids this`}},
	} {
		if got := parse(t, test.rules...).Decide(usual(nil)); got != test.want {
			t.Errorf("%s: %+v", test.rules, got)
		}
	}
}

// Each condition alone, with a rule that allows and with one that forbids.
func TestConditions(t *testing.T) {
	as := func(user string, groups ...string) func(*Request) {
		return func(r *Request) { r.Person = Person{User: user, Groups: groups} }
	}
	on := func(host string) func(*Request) { return func(r *Request) { r.Host = host } }
	do := func(method string) func(*Request) { return func(r *Request) { r.Method = method } }
	open := func(path string) func(*Request) { return func(r *Request) { r.URL = &url.URL{Path: path} } }
	from := func(address string) func(*Request) {
		return func(r *Request) { r.From = netip.MustParseAddr(address) }
	}
	at := func(text string) func(*Request) {
		return func(r *Request) {
			when, err := time.Parse(time.RFC3339Nano, text)
			if err != nil {
				t.Fatal(err)
			}
			r.At = when
		}
	}
	for _, test := range []struct {
		rule string
		fits []func(*Request)
		not  []func(*Request)
	}{
		{`"users": ["bob", "alice"], "hosts": ["*"]`,
			[]func(*Request){as("alice"), as("bob", "other")},
			[]func(*Request){as("Alice"), as("alic"), as("alice2"), as("carol", "alice", "bob"), as("*")}},
		{`"groups": ["staff", "admins"], "hosts": ["*"]`,
			[]func(*Request){as("x", "staff"), as("x", "a", "admins")},
			[]func(*Request){as("staff"), as("x"), as("x", "Staff", "staff ", "staf", "")}},
		{everybody, []func(*Request){as("x"), on("shop"), do("DELETE"), open("/"), from("2001:db8::1")}, nil},
		{`"users": ["*"], "hosts": ["shop"]`, []func(*Request){on("shop")}, []func(*Request){on("wiki"), on("")}},
		{everybody + `, "methods": ["GET", "PUT"]`,
			[]func(*Request){do("GET"), do("PUT")}, []func(*Request){do("HEAD"), do("POST"), do("OPTIONS")}},
		{everybody + `, "paths": ["/docs", "/a b/ü/"]`,
			[]func(*Request){open("/docs"), open("/docs/"), open("/docs/x/y"), open("/a b/ü"), open("/a b/ü/x")},
			[]func(*Request){open("/"), open("/doc"), open("/docs2"), open("/docs.html"), open("/x/docs"), open("/a b")}},
		{everybody + `, "paths": ["/"]`, []func(*Request){open("/"), open("/x")}, nil},
		{everybody + `, "networks": ["192.0.2.0/24", "2001:db8::/32", "fe80::/10"]`,
			[]func(*Request){from("192.0.2.0"), from("192.0.2.255"), from("2001:db8::7"),
				// The same addresses in another form. netip says that they are in no network.
				from("::ffff:192.0.2.7"), from("fe80::1%eth0")},
			[]func(*Request){from("192.0.3.0"), from("2001:db9::"), from("::192.0.2.7"), from("::ffff:192.0.3.1")}},
		// 08:00 in Karachi is 03:00 in UTC.
		{everybody + `, "hours": "08:00-18:00"`,
			[]func(*Request){at("2027-01-04T08:00:00+05:00"), at("2027-01-04T17:59:59.999+05:00"), at("2027-01-04T03:00:00Z")},
			[]func(*Request){at("2027-01-04T07:59:59.999+05:00"), at("2027-01-04T18:00:00+05:00"), at("2027-01-04T17:00:00Z")}},
		{everybody + `, "hours": "00:00-24:00"`,
			[]func(*Request){at("2027-01-04T00:00:00+05:00"), at("2027-01-04T23:59:59+05:00")}, nil},
		// In Karachi, Monday begins when it is still Sunday in UTC.
		{everybody + `, "days": ["mon", "sat"]`,
			[]func(*Request){at("2027-01-03T19:00:00Z"), at("2027-01-04T18:59:59Z"), at("2027-01-02T10:00:00Z")},
			[]func(*Request){at("2027-01-03T18:59:59Z"), at("2027-01-04T19:00:00Z"), at("2027-01-03T10:00:00Z")}},
		// All of them must fit, and not only one.
		{`"users": ["alice"], "hosts": ["wiki"], "paths": ["/docs"], "methods": ["GET"], "days": ["mon"],
			"hours": "09:00-11:00", "networks": ["192.0.2.0/24"]`,
			[]func(*Request){nil},
			[]func(*Request){as("bob"), on("shop"), open("/"), do("PUT"), from("192.0.3.1"),
				at("2027-01-05T10:00:00+05:00"), at("2027-01-04T12:00:00+05:00")}},
	} {
		allowing := parse(t, `{"name": "r", "effect": "allow", `+test.rule+`}`)
		denying := parse(t, `{"name": "r", "effect": "deny", `+test.rule+`}`, allowAll)
		for i, change := range append(slices.Clone(test.fits), test.not...) {
			r, want := usual(change), i < len(test.fits)
			if got := allowing.Decide(r); got.Allowed != want || got.Unclear {
				t.Errorf("allow %s, %+v: %+v", test.rule, r, got)
			}
			if got := denying.Decide(r); got.Allowed == want || got.Unclear {
				t.Errorf("deny %s, %+v: %+v", test.rule, r, got)
			}
		}
	}
}

// Who has shown no certificate is no device, and not "every device".
func TestDevices(t *testing.T) {
	for _, test := range []struct {
		devices   string
		fits, not []string
	}{
		{`["*"]`, []string{"laptop-7", "x", "*"}, []string{""}},
		{`["laptop-7", "a b"]`, []string{"laptop-7", "a b"}, []string{"", "laptop-8", "Laptop-7", "laptop-7 ", "laptop", "*"}},
	} {
		p := parse(t, `{"name": "r", "effect": "allow", `+everybody+`, "devices": `+test.devices+`}`)
		for i, device := range append(slices.Clone(test.fits), test.not...) {
			if got := p.Decide(usual(func(r *Request) { r.Device = device })); got.Allowed != (i < len(test.fits)) {
				t.Errorf("%s, %q: %+v", test.devices, device, got)
			}
		}
	}
	// A device makes no difference for a rule that does not ask for it.
	if got := parse(t, allowAll).Decide(usual(func(r *Request) { r.Device = "x" })); !got.Allowed {
		t.Errorf("%+v", got)
	}
}

// We do not know if the upstream makes a difference between "/admin" and "/ADMIN". So a permission is only
// for the exact path, but what is forbidden is forbidden in both.
func TestLargeLetters(t *testing.T) {
	allowing := parse(t, `{"name": "r", "effect": "allow", `+everybody+`, "paths": ["/Docs"]}`)
	denying := parse(t, `{"name": "r", "effect": "deny", `+everybody+`, "paths": ["/Docs"]}`, allowAll)
	for path, want := range map[string][2]bool{
		"/Docs/x": {true, false}, "/docs/x": {false, false}, "/DOCS": {false, false}, "/docs2": {false, true},
	} {
		r := usual(func(r *Request) { r.URL = &url.URL{Path: path} })
		if got := [2]bool{allowing.Decide(r).Allowed, denying.Decide(r).Allowed}; got != want {
			t.Errorf("%s: %v, and not %v", path, got, want)
		}
	}
}

// A provider that leaves the groups out must not open what is forbidden for a group.
func TestUnknownGroups(t *testing.T) {
	const (
		contractors = `{"name": "contractors", "effect": "deny", "groups": ["contractors"], "hosts": ["*"]}`
		staff       = `{"name": "staff", "effect": "allow", "groups": ["staff"], "hosts": ["*"]}`
	)
	unknown := usual(func(r *Request) { r.Person = Person{User: "alice", GroupsUnknown: true} })
	none := usual(func(r *Request) { r.Person.Groups = nil })
	for _, test := range []struct {
		rules  []string
		r      Request
		want   bool
		reason string
	}{
		{[]string{contractors, allowAll}, none, true, `the rule "all" allows this`},
		{[]string{contractors, allowAll}, unknown, false, `the rule "contractors" forbids this`},
		{[]string{staff}, none, false, "no rule allows this"},
		{[]string{staff}, unknown, false, "no rule allows this, and the provider does not say the groups"},
		{[]string{allowAll}, unknown, true, `the rule "all" allows this`},
	} {
		if got := parse(t, test.rules...).Decide(test.r); got.Allowed != test.want || got.Reason != test.reason {
			t.Errorf("%s, %+v: %+v", test.rules, test.r.Person, got)
		}
	}
}

// Who can send something that the rules do not understand must not come through, also if everything is allowed.
func TestWhatIsNotClearIsForbidden(t *testing.T) {
	p := parse(t, allowAll)
	at := func(target string) func(*Request) {
		address, err := url.ParseRequestURI(target)
		if err != nil {
			t.Fatal(err)
		}
		return func(r *Request) { r.URL = address }
	}
	for _, test := range []struct {
		change func(*Request)
		want   string
	}{
		{func(r *Request) { r.Person.User = "" }, "there is no user"},
		{func(r *Request) { r.From = netip.Addr{} }, "the address of the client is not known"},
		{func(r *Request) { r.Method = "get" }, `the method "get" is not one of GET, HEAD`},
		{func(r *Request) { r.Method = "FOO" }, `the method "FOO"`},
		{func(r *Request) { r.Method = "PROPFIND" }, `the method "PROPFIND"`},
		{func(r *Request) { r.Method = "" }, `the method ""`},
		{func(r *Request) { r.URL = &url.URL{} }, "does not begin with '/'"},
		{at("http:admin"), "does not begin with '/'"},
		{at("/a/../b"), "'.' or '..'"}, {at("/a/%2e%2E"), "'.' or '..'"}, {at("/."), "'.' or '..'"}, {at("/./a"), "'.' or '..'"},
		{at("//a"), "a part without a name"}, {at("/a//"), "a part without a name"},
		{at("/a%2fb"), "%2F"}, {at("/a%2Fb"), "%2F"},
		{at(`/a\b`), `'\'`}, {at("/a%5cb"), `'\'`}, {at("/a%5C"), `'\'`},
		{at("/a;b"), "';'"}, {at("/a%3bb"), "';'"}, {at("/a/..;/b"), "';'"},
		{at("/%2561"), "two times"}, {at("/a%252Fb"), "two times"}, {at("/a%255c"), "two times"},
		{at("/a%00"), "no text"}, {at("/a%0d%0ab"), "no text"}, {at("/a%7f"), "no text"}, {at("/a%ff"), "no text"},
		{at("/a%c0%af"), "no text"}, {at("/a%C2%85"), "no text"},
	} {
		got := p.Decide(usual(test.change))
		if got.Allowed || !got.Unclear || got.Rule != "" || !strings.Contains(got.Reason, test.want) {
			t.Errorf("%s: %+v", test.want, got)
		}
	}
	for _, target := range []string{"/", "/a/", "/a.b/..c/d../...", "/100%25", "/50%25-off", "/a%3Fb", "/a%23b", "/%E2%82%AC", "/a+b:c@d,e=f&g", "/.well-known/x"} {
		if got := p.Decide(usual(at(target))); !got.Allowed {
			t.Errorf("%s: %+v", target, got)
		}
	}
}

func TestGroupsOfTheRules(t *testing.T) {
	p := parse(t, allowAll, `{"name": "a", "effect": "deny", "groups": ["x", "y"], "hosts": ["*"]}`,
		`{"name": "b", "effect": "allow", "groups": ["z"], "hosts": ["*"]}`)
	if got := p.Groups(); !reflect.DeepEqual(got, []string{"x", "y", "z"}) {
		t.Errorf("the groups are %q", got)
	}
}
