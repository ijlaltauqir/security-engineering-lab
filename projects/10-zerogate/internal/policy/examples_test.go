package policy

import (
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

const (
	docs    = `{"name": "docs", "effect": "allow", "groups": ["staff"], "hosts": ["wiki"], "paths": ["/docs"]}`
	visitor = `"usual": {"host": "wiki", "method": "GET", "path": "/docs", "from": "192.0.2.7",
		"at": "2027-01-04T10:00:00+05:00", "user": "alice", "groups": []}`
)

func TestExamples(t *testing.T) {
	secret := `{"name": "secret", "effect": "deny", "groups": ["guests"], "hosts": ["*"]}`
	for _, test := range []struct {
		tests    string
		problems int
		want     string
	}{
		{`{"want": "allow", "groups": ["staff"]}, {"want": "deny", "groups": ["guests"], "method": "PUT"}`, 0,
			`ok     allow  alice GET wiki/docs: the rule "docs" allows this
ok     deny   alice PUT wiki/docs: the rule "secret" forbids this
`},
		{`{"want": "deny", "groups": ["staff"]}, {"want": "allow", "groups": ["guests"]}`, 2,
			`WRONG  allow  alice GET wiki/docs: the rule "docs" allows this
WRONG  deny   alice GET wiki/docs: the rule "secret" forbids this
`},
		// The groups of one test are not there in the next one. And without groups is not the same as "no groups".
		{`{"want": "allow", "groups": ["staff", "x"]}, {"want": "deny"}, {"want": "deny", "groups": null, "path": "/a%2Fb"},
			{"want": "deny", "groups": null}`, 0,
			`ok     allow  alice GET wiki/docs: the rule "docs" allows this
ok     deny   alice GET wiki/docs: no rule allows this
ok     deny   alice GET wiki/a%2Fb: the path "/a%2Fb" is not clear: there is a '/' as %2F in it
ok     deny   alice GET wiki/docs: the rule "secret" forbids this
`},
		// A rule that nobody tests could have a wrong name in it.
		{`{"want": "deny", "user": "bob", "host": "shop"}`, 2,
			`ok     deny   bob GET shop/docs: no rule allows this
WRONG  the rule "secret" decides in no test
WRONG  the rule "docs" decides in no test
`},
	} {
		var out strings.Builder
		p := parse(t, secret, docs)
		problems, err := p.Test(hosts, strings.NewReader(`{`+visitor+`, "tests": [`+test.tests+`]}`), &out)
		if problems != test.problems || err != nil || out.String() != test.want {
			t.Errorf("%s: %d problems, error %v\n%s", test.tests, problems, err, &out)
		}
	}
}

// Without a device in the test, the client has shown no certificate.
func TestExamplesWithADevice(t *testing.T) {
	laptop := `{"name": "laptop", "effect": "allow", "users": ["*"], "hosts": ["*"], "devices": ["laptop-7"]}`
	var out strings.Builder
	problems, err := parse(t, laptop).Test(hosts, strings.NewReader(`{`+visitor+`, "tests": [
		{"want": "allow", "device": "laptop-7"}, {"want": "deny", "device": "laptop-8"}, {"want": "deny"}]}`), &out)
	if problems != 0 || err != nil {
		t.Errorf("%d problems, error %v\n%s", problems, err, &out)
	}
}

// A rule behind another one that always wins is dead. The tests can only find this because each rule needs one.
func TestADeadRuleIsFound(t *testing.T) {
	never := `{"name": "never", "effect": "deny", "users": ["bob"], "hosts": ["*"]}`
	var out strings.Builder
	problems, err := parse(t, allowAll, never).Test(hosts,
		strings.NewReader(`{`+visitor+`, "tests": [{"want": "allow"}, {"want": "deny", "user": "bob"}]}`), &out)
	if problems != 2 || err != nil || !strings.Contains(out.String(), `the rule "never" decides in no test`) {
		t.Errorf("%d problems, error %v\n%s", problems, err, &out)
	}
}

func TestEveryMistakeInTheExamplesIsAnError(t *testing.T) {
	without := func(name, replacement string) string {
		lines := strings.Split(visitor, name)
		if len(lines) != 2 {
			t.Fatalf("%q is not there", name)
		}
		return `{` + lines[0] + replacement + lines[1] + `, "tests": [{"want": "deny"}]}`
	}
	one := func(text string) string { return `{` + visitor + `, "tests": [{"want": "deny"}, ` + text + `]}` }
	for _, test := range []struct{ text, want string }{
		{``, "EOF"},
		{`{}`, "tests: there must be at least one"},
		{`{"tests": []}`, "tests: there must be at least one"},
		{`{"test": []}`, `unknown object member name "test"`},
		{`{"usual": {"users": "a"}, "tests": [{}]}`, `usual: json: cannot unmarshal`},
		{`{"usual": null, "tests": [{"want": "deny"}]}`, "tests[0]: user: it is missing"},
		{`{"tests": [{"want": "deny"}]}`, "tests[0]: user: it is missing"},
		{one(`{}`), `tests[1]: want: "" is not "allow" or "deny"`},
		{one(`null`), `tests[1]: want`},
		{one(`{"want": "ok"}`), `tests[1]: want: "ok"`},
		{one(`{"want": "deny", "wamt": "allow"}`), `tests[1]: json: cannot unmarshal`},
		{one(`{"want": "deny", "host": "wikii"}`), `tests[1]: host: "wikii": there is no route`},
		{one(`{"want": "deny", "path": "docs"}`), "tests[1]: path: parse"},
		{one(`{"want": "deny", "path": "/%zz"}`), "tests[1]: path: parse"},
		{one(`{"want": "deny", "from": "192.0.2"}`), "tests[1]: json: cannot unmarshal"},
		{one(`{"want": "deny", "at": "10:00"}`), "tests[1]: json: cannot unmarshal"},
		// What is missing could be the reason for a "deny", and then the test would be worth nothing.
		{without(`"user": "alice"`, `"user": ""`), "tests[0]: user: it is missing"},
		{without(`"host": "wiki"`, `"host": ""`), "tests[0]: host"},
		{without(`"method": "GET", `, ``), "tests[0]: method: it is missing"},
		{without(`"path": "/docs", `, ``), "tests[0]: path"},
		{without(`"from": "192.0.2.7"`, `"from": ""`), "tests[0]: from: it is missing"},
		{without(`"at": "2027-01-04T10:00:00+05:00", `, ``), "tests[0]: at: it is missing"},
		{strings.Repeat(" ", 1<<20) + `{}`, "larger than 1048576 bytes"},
	} {
		var out strings.Builder
		// In each run, the JSON package of Go takes "cannot" or "unable to" at random, so that no program
		// depends on its messages.
		_, err := parse(t, allowAll).Test(hosts, strings.NewReader(test.text), &out)
		if err == nil || !strings.Contains(strings.Replace(err.Error(), "unable to", "cannot", 1), test.want) {
			t.Errorf("%.300s:\n got %v\nwant %s", test.text, err, test.want)
		}
	}
	broken := errors.New("the disk is broken")
	if _, err := parse(t, allowAll).Test(hosts, iotest.ErrReader(broken), &strings.Builder{}); err != broken {
		t.Errorf("error %v", err)
	}
}
