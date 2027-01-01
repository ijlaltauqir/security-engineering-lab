package policy

import (
	"cmp"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // the time zones are in the program, because a small container has none
)

const (
	allow = "allow"
	deny  = "deny"
)

var (
	// CONNECT and TRACE are missing, because the gate never gives them on.
	methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	days    = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"} // as in time.Weekday
)

// Policy is the part of the settings with the rules.
type Policy struct {
	TimeZone TimeZone `json:"time_zone"`
	Rules    []Rule   `json:"rules"`
}

// Rule says what some people may do, or may not do. A name, the effect, the people and the hosts must be
// there. Each of the others makes the rule smaller.
type Rule struct {
	Name     string             `json:"name"`
	Effect   string             `json:"effect"` // "allow" or "deny"
	Users    List[string]       `json:"users"`  // either users or groups
	Groups   List[string]       `json:"groups"`
	Hosts    List[string]       `json:"hosts"`
	Paths    List[string]       `json:"paths"` // each one stands for itself and everything below
	Methods  List[string]       `json:"methods"`
	Days     List[string]       `json:"days"`
	Hours    Hours              `json:"hours"`
	Networks List[netip.Prefix] `json:"networks"`
	Devices  List[string]       `json:"devices"` // the names in the certificates of the clients
}

// List can be missing in a rule, but not empty. Somebody who deletes the last user from "users": ["bob"]
// means "nobody", and for the program it could mean "I do not care who". So this is an error, and null too.
type List[T any] []T

// UnmarshalJSON is called by the JSON package for each list that is there.
func (l *List[T]) UnmarshalJSON(data []byte) error {
	if err := json.Unmarshal(data, (*[]T)(l)); err != nil {
		return err
	}
	if len(*l) == 0 {
		return errors.New("an empty list could mean everything or nothing, so this is not possible")
	}
	return nil
}

// Hours are a part of the day, such as "08:00-18:00". At 18:00, it is over.
type Hours struct {
	from, until int // minutes after midnight
}

// UnmarshalJSON is called by the JSON package, also for null.
func (h *Hours) UnmarshalJSON(data []byte) (err error) {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	from, until, _ := strings.Cut(text, "-")
	var badFrom, badUntil error
	h.from, badFrom = minutes(from)
	h.until, badUntil = minutes(until)
	if badFrom != nil || badUntil != nil {
		return fmt.Errorf("%q: this must be like 08:00-18:00", text)
	}
	// With "22:00-06:00" and "mon", it is not clear to which day the morning belongs.
	if h.from >= h.until {
		return fmt.Errorf("%q: the end must be after the beginning. For a night, take two rules", text)
	}
	return nil
}

func minutes(text string) (int, error) {
	if text == "24:00" {
		return 24 * 60, nil
	}
	at, err := time.Parse("15:04", text)
	return at.Hour()*60 + at.Minute(), err
}

func (h Hours) isMissing() bool {
	return h.until == 0
}

func (h Hours) has(at time.Time) bool {
	minute := at.Hour()*60 + at.Minute()
	return h.from <= minute && minute < h.until
}

// TimeZone is a name like "Asia/Karachi". Without it, "18:00" would depend on the computer, and in a
// container this is mostly UTC.
type TimeZone struct{ *time.Location }

// UnmarshalText is called by the JSON package.
func (z *TimeZone) UnmarshalText(text []byte) (err error) {
	name := string(text)
	if name == "" || name == "Local" { // Go takes these two for UTC, and for the setting of the computer
		return fmt.Errorf("%q: this must be a name like Asia/Karachi or UTC", name)
	}
	z.Location, err = time.LoadLocation(name)
	return err
}

// Check looks for rules that are not complete, and for mistakes that would make a rule useless. For a rule
// with "deny", useless means open. The hosts are the names of all services.
func (p Policy) Check(hosts []string) error {
	if len(p.Rules) == 0 {
		return errors.New("rules: there must be at least one, because what no rule allows is forbidden")
	}
	seen := map[string]bool{}
	for i, rule := range p.Rules {
		if err := rule.check(hosts); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		if seen[rule.Name] {
			return fmt.Errorf("rules[%d]: name: %q is there twice", i, rule.Name)
		}
		seen[rule.Name] = true
		if (rule.Days != nil || !rule.Hours.isMissing()) && p.TimeZone.Location == nil {
			return fmt.Errorf("time_zone: it is missing, and rules[%d] needs it", i)
		}
	}
	return nil
}

func (rule Rule) check(hosts []string) error {
	switch {
	case rule.Name == "":
		return errors.New("name: it is missing")
	case rule.Effect != allow && rule.Effect != deny:
		return fmt.Errorf(`effect: %q is not "allow" or "deny"`, rule.Effect)
	case rule.Users == nil && rule.Groups == nil:
		return errors.New(`users, groups: one of them must be there. For everybody, write "users": ["*"]`)
	case rule.Users != nil && rule.Groups != nil:
		return errors.New("users, groups: it is not clear if one or both must fit, so take two rules")
	case rule.Hosts == nil:
		return errors.New(`hosts: it is missing. For all services, write "hosts": ["*"]`)
	// Who has the forbidden certificate would simply not show it, and the rule would not fit.
	case rule.Effect == deny && rule.Devices != nil:
		return errors.New(`devices: this is only possible with "allow", because nobody must show his certificate`)
	}
	return cmp.Or( // the first error, or nil
		checkEach("users", rule.Users, isAll(rule.Users), checkUser),
		checkEach("groups", rule.Groups, false, checkName),
		checkEach("hosts", rule.Hosts, isAll(rule.Hosts), func(name string) string {
			return unless(slices.Contains(hosts, name), "there is no route with this host")
		}),
		checkEach("paths", rule.Paths, false, func(path string) string {
			return cmp.Or(
				unless(!strings.Contains(path, "*"), "a '*' is not possible. A path always stands for everything below it, too"),
				unless(!encoded.MatchString(path), "write it without '%', as people read it"),
				findTrick(path, path))
		}),
		checkEach("methods", rule.Methods, false, func(name string) string {
			return unless(slices.Contains(methods, name), "it is not one of "+strings.Join(methods, ", "))
		}),
		checkEach("days", rule.Days, false, func(name string) string {
			return unless(slices.Contains(days, name), "it is not one of "+strings.Join(days, ", "))
		}),
		checkEach("networks", rule.Networks, false, checkNetwork),
		checkEach("devices", rule.Devices, isAll(rule.Devices), checkName),
	)
}

// isAll says if a list is only a "*". This stands for everybody, for all services or for all devices.
func isAll(list []string) bool {
	return len(list) == 1 && list[0] == "*"
}

// checkEach calls a function for each entry of a list. It gives the problem as a text, or nothing.
func checkEach[T any](name string, list []T, skip bool, problem func(T) string) error {
	if skip {
		return nil
	}
	for i, entry := range list {
		if text := problem(entry); text != "" {
			return fmt.Errorf("%s[%d]: \"%v\": %s", name, i, entry, text)
		}
	}
	return nil
}

func unless(good bool, problem string) string {
	if good {
		return ""
	}
	return problem
}

func checkName(name string) string {
	return cmp.Or(
		unless(name != "", "it is empty"),
		unless(strings.TrimSpace(name) == name, "there is a space at the beginning or at the end"),
		// Somebody could believe that "*@example.com" works.
		unless(!strings.Contains(name, "*"), `a '*' is only possible in "users", "hosts" and "devices", and only alone`),
	)
}

func checkUser(name string) string {
	strange := strings.ContainsFunc(name, func(char rune) bool { return char < ' ' || char > '~' })
	return cmp.Or(checkName(name), unless(!strange, "no user has such a name, because only ASCII comes in"))
}

func checkNetwork(network netip.Prefix) string {
	return cmp.Or(
		unless(network.IsValid(), "this must be like 192.0.2.0/24"),
		unless(!network.Addr().Is4In6(), "write it as an IPv4 network, like 192.0.2.0/24"),
		// 192.0.2.7/24 is the whole network, but maybe somebody means only this one computer.
		unless(network == network.Masked(), fmt.Sprintf("do you mean %s, or only %s/%d?",
			network.Masked(), network.Addr(), network.Addr().BitLen())),
	)
}
