package policy

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"time"
)

const maxFileBytes = 1 << 20

// example is a request in a file with tests, and what should happen with it.
type example struct {
	Want   string     `json:"want"` // "allow" or "deny"
	User   string     `json:"user"`
	Groups []string   `json:"groups"` // without it, the provider has said nothing about groups
	Host   string     `json:"host"`
	Method string     `json:"method"`
	Path   string     `json:"path"` // as the client sends it, so also with %2F
	From   netip.Addr `json:"from"`
	At     time.Time  `json:"at"`
	Device string     `json:"device"` // without it, the client has shown no certificate
}

// Test asks the rules about all examples in a file, and writes one line for each of them. It also wants an
// example for each rule. So it finds a rule that never decides, because another one before it always does,
// or because a name in it is wrong. It returns the number of problems.
func (p Policy) Test(hosts []string, file io.Reader, out io.Writer) (problems int, err error) {
	data, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil {
		return 0, err
	}
	if len(data) > maxFileBytes {
		return 0, fmt.Errorf("larger than %d bytes", maxFileBytes)
	}
	var content struct {
		Usual jsontext.Value   `json:"usual"` // for what is not in a test
		Tests []jsontext.Value `json:"tests"`
	}
	strict := json.RejectUnknownMembers(true)
	if err := json.Unmarshal(data, &content, strict); err != nil {
		return 0, err
	}
	if len(content.Tests) == 0 {
		return 0, errors.New("tests: there must be at least one")
	}

	used := map[string]bool{}
	for i, text := range content.Tests {
		var test example
		if content.Usual != nil {
			if err := json.Unmarshal(content.Usual, &test, strict); err != nil {
				return 0, fmt.Errorf("usual: %w", err)
			}
		}
		// What is in the test replaces the usual value.
		if err := json.Unmarshal(text, &test, strict); err != nil {
			return 0, fmt.Errorf("tests[%d]: %w", i, err)
		}
		request, err := test.request(hosts)
		if err != nil {
			return 0, fmt.Errorf("tests[%d]: %w", i, err)
		}
		decision := p.Decide(request)
		used[decision.Rule] = true
		result, got := "ok   ", deny
		if decision.Allowed {
			got = allow
		}
		if got != test.Want {
			result = "WRONG"
			problems++
		}
		fmt.Fprintf(out, "%s  %-5s  %s %s %s%s: %s\n",
			result, got, test.User, test.Method, test.Host, test.Path, decision.Reason)
	}
	for _, rule := range p.Rules {
		if !used[rule.Name] {
			fmt.Fprintf(out, "WRONG  the rule %q decides in no test\n", rule.Name)
			problems++
		}
	}
	return problems, nil
}

// request makes the same of an example as the gate makes of a real request. What is missing is an error.
// Otherwise, a test could be right only because its request is never possible.
func (e example) request(hosts []string) (Request, error) {
	address, err := url.ParseRequestURI(e.Path) // as in net/http
	switch {
	case e.Want != allow && e.Want != deny:
		return Request{}, fmt.Errorf(`want: %q is not "allow" or "deny"`, e.Want)
	case e.User == "":
		return Request{}, errors.New("user: it is missing")
	case !slices.Contains(hosts, e.Host):
		return Request{}, fmt.Errorf("host: %q: there is no route with this host", e.Host)
	case e.Method == "":
		return Request{}, errors.New("method: it is missing")
	case err != nil:
		return Request{}, fmt.Errorf("path: %w", err)
	case !e.From.IsValid():
		return Request{}, errors.New("from: it is missing. This is the address of the client, like 192.0.2.7")
	case e.At.IsZero():
		return Request{}, errors.New("at: it is missing. This is a time like 2027-01-04T10:00:00+05:00")
	}
	return Request{
		Person: Person{User: e.User, Groups: e.Groups, GroupsUnknown: e.Groups == nil},
		Host:   e.Host, Method: e.Method, URL: address, From: e.From, At: e.At, Device: e.Device,
	}, nil
}
