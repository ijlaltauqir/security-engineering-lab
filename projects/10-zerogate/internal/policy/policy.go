// Package policy decides who may do what. The rules are a list, and the first one that fits decides. If
// none of them fits, the answer is no.
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Person is somebody whom the identity provider knows.
type Person struct {
	User   string
	Groups []string
	// The provider has said nothing about groups, or nothing that we can read. This is not the same as "he
	// is in no group". In JSON, an empty list and a missing one become the same, so it has its own name.
	GroupsUnknown bool
}

// Request is everything that a rule can ask for.
type Request struct {
	Person Person
	Host   string // the name from the settings
	Method string
	URL    *url.URL
	From   netip.Addr // who has made the connection, and not what a header says
	Device string     // the name in the certificate of the client, or nothing if he has shown none
	At     time.Time
}

// Decision is the answer. If somebody forgets to fill it in, it is a no.
type Decision struct {
	Allowed bool
	Unclear bool   // no rule was asked, because two programs could understand this request differently
	Rule    string // the name of the rule that has decided, or nothing if it was none
	Reason  string // for the log
}

// Decide asks the rules from top to bottom.
func (p Policy) Decide(r Request) Decision {
	if err := checkRequest(r); err != nil {
		return Decision{Unclear: true, Reason: err.Error()}
	}
	if p.TimeZone.Location != nil {
		r.At = r.At.In(p.TimeZone.Location)
	}
	for _, rule := range p.Rules {
		if !rule.fits(r) {
			continue
		}
		if rule.Effect == allow {
			return Decision{Allowed: true, Rule: rule.Name, Reason: fmt.Sprintf("the rule %q allows this", rule.Name)}
		}
		return Decision{Rule: rule.Name, Reason: fmt.Sprintf("the rule %q forbids this", rule.Name)}
	}
	if r.Person.GroupsUnknown {
		return Decision{Reason: "no rule allows this, and the provider does not say the groups"}
	}
	return Decision{Reason: "no rule allows this"}
}

// Groups are all groups that a rule names. The others make no difference.
func (p Policy) Groups() (names []string) {
	for _, rule := range p.Rules {
		names = append(names, rule.Groups...)
	}
	return names
}

// fits says if everything in the rule is true. What is not in the rule makes no difference.
func (rule Rule) fits(r Request) bool {
	return rule.fitsPerson(r.Person) &&
		(isAll(rule.Hosts) || slices.Contains(rule.Hosts, r.Host)) &&
		(rule.Paths == nil || rule.fitsPath(r.URL.Path)) &&
		(rule.Methods == nil || slices.Contains(rule.Methods, r.Method)) &&
		(rule.Days == nil || slices.Contains(rule.Days, days[r.At.Weekday()])) &&
		(rule.Hours.isMissing() || rule.Hours.has(r.At)) &&
		(rule.Networks == nil || rule.fitsNetwork(r.From)) &&
		(rule.Devices == nil || rule.fitsDevice(r.Device))
}

func (rule Rule) fitsPerson(who Person) bool {
	if rule.Users != nil {
		return isAll(rule.Users) || slices.Contains(rule.Users, who.User)
	}
	// He could be in the group, or not. So he gets nothing that the group may do, and what is forbidden
	// for the group is also forbidden for him.
	if who.GroupsUnknown {
		return rule.Effect != allow
	}
	return slices.ContainsFunc(who.Groups, func(name string) bool { return slices.Contains(rule.Groups, name) })
}

func (rule Rule) fitsPath(path string) bool {
	return slices.ContainsFunc(rule.Paths, func(folder string) bool {
		// For some programs, "/ADMIN" is the same page as "/admin". We do not know this. So a permission
		// is only for the exact name, but "/admin" forbids both.
		if rule.Effect != allow {
			return isBelow(strings.ToLower(path), strings.ToLower(folder))
		}
		return isBelow(path, folder)
	})
}

// isBelow says if the path is this folder, or something in it. In "/admin", there is "/admin/users", but
// not "/administrator".
func isBelow(path, folder string) bool {
	folder = strings.TrimSuffix(folder, "/")
	return path == folder || strings.HasPrefix(path, folder+"/")
}

func (rule Rule) fitsNetwork(from netip.Addr) bool {
	// 192.0.2.1 can also come as ::ffff:192.0.2.1, and fe80::1 as fe80::1%eth0. For netip, these are in no
	// network, and then a rule that forbids a network would not see them.
	from = from.Unmap().WithZone("")
	return slices.ContainsFunc(rule.Networks, func(network netip.Prefix) bool { return network.Contains(from) })
}

func (rule Rule) fitsDevice(device string) bool {
	return device != "" && (isAll(rule.Devices) || slices.Contains(rule.Devices, device))
}

// checkRequest refuses what no rule can judge. The gate reads the request, and then the upstream reads it
// again. If the two of them see something different, the rules were asked about the wrong request.
func checkRequest(r Request) error {
	if r.Person.User == "" {
		return errors.New("there is no user")
	}
	if !r.From.IsValid() {
		return errors.New("the address of the client is not known")
	}
	// Some programs take "post" for "POST", or do a GET if they do not know the method. So with "post" or
	// "FOO", somebody could go around a rule that forbids some methods.
	if !slices.Contains(methods, r.Method) {
		return fmt.Errorf("the method %.20q is not one of %s", r.Method, strings.Join(methods, ", "))
	}
	// Path is without the %-signs, and EscapedPath is how it goes to the upstream.
	if problem := findTrick(r.URL.EscapedPath(), r.URL.Path); problem != "" {
		return fmt.Errorf("the path %.100q is not clear: %s", r.URL.EscapedPath(), problem)
	}
	return nil
}
