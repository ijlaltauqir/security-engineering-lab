package policy

import (
	"strings"
	"testing"
)

func TestGoodRules(t *testing.T) {
	for _, text := range []string{
		`{"rules": [` + allowAll + `]}`,
		`{"rules": [{"name": "a", "effect": "deny", "groups": ["a b", "Köln", "x"], "hosts": ["shop", "wiki"]}]}`,
		`{"rules": [{"name": "a", "effect": "allow", "users": ["auth0|1:2", "~Alice B."], "hosts": ["*"]}]}`,
		`{"rules": [{"name": "a", "effect": "allow", ` + everybody + `, "paths": ["/", "/a/", "/a b/ü.html"]}]}`,
		`{"rules": [{"name": "a", "effect": "allow", ` + everybody + `, "networks": ["192.0.2.7/32", "::1/128", "0.0.0.0/0"]}]}`,
		`{"time_zone": "UTC", "rules": [{"name": "a", "effect": "allow", ` + everybody + `, "hours": "23:59-24:00"}]}`,
		`{"time_zone": "Asia/Karachi", "rules": [{"name": "a", "effect": "allow", ` + everybody + `, "days": ["sun"]}]}`,
	} {
		if _, err := read(text); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
}

// A rule with "deny" that never fits, because there is a mistake in it, looks the same as one that works.
func TestEveryMistakeInARuleIsAnError(t *testing.T) {
	rule := func(text string) string { return `{"rules": [{"name": "a", "effect": "deny", ` + text + `}]}` }
	more := func(text string) string { return rule(everybody + ", " + text) }
	device := func(list string) string {
		return `{"rules": [{"name": "a", "effect": "allow", ` + everybody + `, "devices": ` + list + `}]}`
	}
	const hostsAll = `, "hosts": ["*"]`
	for _, test := range []struct{ text, want string }{
		{`{}`, "rules: there must be at least one"},
		{`{"rules": [` + allowAll + `, ` + allowAll + `]}`, `rules[1]: name: "all" is there twice`},
		{`{"rules": [` + allowAll + `, {}]}`, "rules[1]: name: it is missing"},
		{`{"rules": [{"name": "a", ` + everybody + `}]}`, `rules[0]: effect: "" is not "allow" or "deny"`},
		{`{"rules": [{"name": "a", "effect": "Allow", ` + everybody + `}]}`, `effect: "Allow"`},

		// Who forgets one of these would say more than he wants.
		{rule(`"hosts": ["*"]`), "users, groups: one of them must be there"},
		{rule(`"users": ["*"]`), "hosts: it is missing"},
		{rule(`"users": ["a"], "groups": ["b"]` + hostsAll), "take two rules"},

		// An empty list could be everything or nothing.
		{rule(`"users": []` + hostsAll), "an empty list"},
		{rule(`"users": null` + hostsAll), "an empty list"},
		{rule(`"groups": []` + hostsAll), "an empty list"},
		{rule(`"users": ["*"], "hosts": []`), "an empty list"},
		{more(`"paths": []`), "an empty list"},
		{more(`"paths": null`), "an empty list"},
		{more(`"methods": []`), "an empty list"},
		{more(`"days": null`), "an empty list"},
		{more(`"networks": []`), "an empty list"},
		{more(`"networks": null`), "an empty list"},
		{more(`"paths": "/a"`), "/rules/0/paths"},
		{more(`"path": ["/a"]`), `unknown object member name "path"`},

		{rule(`"users": ["a", ""]` + hostsAll), `users[1]: "": it is empty`},
		{rule(`"users": [null]` + hostsAll), `users[0]: "": it is empty`},
		{rule(`"users": ["a "]` + hostsAll), "a space at the beginning or at the end"},
		{rule(`"users": ["*@example.com"]` + hostsAll), "only alone"},
		{rule(`"users": ["*", "a"]` + hostsAll), `users[0]: "*": a '*' is only possible`},
		{rule(`"users": ["аdmin"]` + hostsAll), "only ASCII"}, // a Cyrillic а
		{rule(`"users": ["a\u007f"]` + hostsAll), "only ASCII"},
		{rule(`"groups": ["*"]` + hostsAll), `groups[0]: "*": a '*' is only possible`},
		{rule(`"groups": ["\tx"]` + hostsAll), "a space"},
		{rule(`"users": ["*"], "hosts": ["wiki", "wikii"]`), `hosts[1]: "wikii": there is no route with this host`},
		{rule(`"users": ["*"], "hosts": ["*", "wiki"]`), `hosts[0]: "*": there is no route`},
		{rule(`"users": ["*"], "hosts": ["Wiki"]`), "there is no route with this host"},

		{more(`"paths": ["admin"]`), `paths[0]: "admin": it does not begin with '/'`},
		{more(`"paths": [""]`), "it does not begin with '/'"},
		{more(`"paths": ["/admin/*"]`), "a '*' is not possible"},
		{more(`"paths": ["/a/../b"]`), "'.' or '..'"},
		{more(`"paths": ["/a//b"]`), "a part without a name"},
		{more(`"paths": ["/caf%C3%A9"]`), "without '%'"},
		{more(`"paths": ["/a;b"]`), "';'"},

		// These would never fit, because the method comes as it is written here.
		{more(`"methods": ["GET", "post"]`), `methods[1]: "post": it is not one of GET`},
		{more(`"methods": ["*"]`), "it is not one of GET"},
		{more(`"methods": ["TRACE"]`), "it is not one of GET"},

		{more(`"days": ["mon"]`), "time_zone: it is missing, and rules[0] needs it"},
		{more(`"hours": "08:00-18:00"`), "time_zone: it is missing, and rules[0] needs it"},
		{more(`"days": ["Mon"]`), `days[0]: "Mon": it is not one of sun`},
		{more(`"days": ["monday"]`), "it is not one of sun"},
		{more(`"days": [null]`), `days[0]: "": it is not one of sun`},
		{more(`"hours": null`), `"": this must be like 08:00-18:00`},
		{more(`"hours": ""`), "this must be like 08:00-18:00"},
		{more(`"hours": 8`), "/rules/0/hours"},
		{more(`"hours": "08:00"`), "this must be like 08:00-18:00"},
		{more(`"hours": "08:00-25:00"`), "this must be like 08:00-18:00"},
		{more(`"hours": "08:60-18:00"`), "this must be like 08:00-18:00"},
		{more(`"hours": "08:00-18:00-20:00"`), "this must be like 08:00-18:00"},
		{more(`"hours": "8am-6pm"`), "this must be like 08:00-18:00"},
		{more(`"hours": "22:00-06:00"`), "For a night, take two rules"},
		{more(`"hours": "08:00-08:00"`), "the end must be after the beginning"},
		{more(`"hours": "00:00-00:00"`), "the end must be after the beginning"},

		{more(`"networks": ["192.0.2.7/24"]`), "do you mean 192.0.2.0/24, or only 192.0.2.7/32?"},
		{more(`"networks": ["192.0.2.7"]`), "no '/'"},
		{more(`"networks": [""]`), "networks[0]: \"invalid Prefix\": this must be like 192.0.2.0/24"},
		{more(`"networks": ["office"]`), "no '/'"},
		{more(`"networks": ["::ffff:192.0.2.0/120"]`), "write it as an IPv4 network"},

		// Who has the stolen laptop would simply not show its certificate.
		{more(`"devices": ["laptop-7"]`), `devices: this is only possible with "allow"`},
		{more(`"devices": []`), "an empty list"},
		{device(`[""]`), `devices[0]: "": it is empty`},
		{device(`["laptop-*"]`), `devices[0]: "laptop-*": a '*' is only possible`},
		{device(`["*", "a"]`), `devices[0]: "*": a '*' is only possible`},
		{device(`["a", "b "]`), `devices[1]: "b ": there is a space`},

		{`{"time_zone": "Local", "rules": [` + allowAll + `]}`, "this must be a name like Asia/Karachi"},
		{`{"time_zone": "", "rules": [` + allowAll + `]}`, "this must be a name like Asia/Karachi"},
		{`{"time_zone": "Karachi", "rules": [` + allowAll + `]}`, "unknown time zone Karachi"},
		{`{"time_zone": "../../etc/passwd", "rules": [` + allowAll + `]}`, "time: invalid location name"},
	} {
		if _, err := read(test.text); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s:\n got %v\nwant %s", test.text, err, test.want)
		}
	}
}
