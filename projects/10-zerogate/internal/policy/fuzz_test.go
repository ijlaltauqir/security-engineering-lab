package policy

import (
	"net/url"
	"path"
	"regexp"
	"strings"
	"testing"
)

// readers are ways in which other programs read a path. Each one is a trick that has worked somewhere.
var readers = map[string]func(raw string) string{
	"as it is written": decode,
	"two times":        func(raw string) string { return decode(decode(raw)) },
	"one folder up":    func(raw string) string { return clean(decode(raw)) },
	"first the folders, then the %-signs": func(raw string) string {
		return clean(decode(clean(raw)))
	},
	// For some programs, "a%2Fb" is the name of one page, and not a page "b" in the folder "a".
	"%2F is a letter": func(raw string) string {
		return decode(strings.NewReplacer("%2f", "%252f", "%2F", "%252F").Replace(raw))
	},
	"Windows": func(raw string) string { return clean(strings.ReplaceAll(decode(raw), `\`, "/")) },
	"C":       func(raw string) string { text, _, _ := strings.Cut(decode(raw), "\x00"); return text },
	"Java": func(raw string) string {
		folders := strings.Split(raw, "/")
		for i, folder := range folders {
			folders[i], _, _ = strings.Cut(folder, ";")
		}
		return clean(decode(strings.Join(folders, "/")))
	},
}

var twoDigits = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// decode leaves a '%' as it is if there are no two digits behind it. url.PathUnescape would give an error,
// but many programs are not so strict.
func decode(text string) string {
	return twoDigits.ReplaceAllStringFunc(text, func(code string) string {
		letter, err := url.PathUnescape(code)
		if err != nil {
			panic(err)
		}
		return letter
	})
}

// clean goes up for each "..", and makes one '/' of many.
func clean(text string) string {
	cleaned := path.Clean("/" + text)
	if strings.HasSuffix(text, "/") && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned
}

// If findTrick finds nothing in a path, then all of these programs must open the page that the rules have
// seen. Otherwise, somebody could get a page that is forbidden.
func FuzzPath(f *testing.F) {
	for _, raw := range []string{
		"/", "/wiki/page", "/caf%C3%A9/100%25", "/wiki/a.b..c/...", "/wiki/", "/%61dmin",
		"/wiki/../admin", "/wiki/%2e%2e/admin", "//admin", "/wiki%2fadmin", `/wiki\admin`, "/wiki/..;/admin",
		"/%2561dmin", "/admin%00.html", "/wiki/./admin", "http:admin", "/admin%ff",
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		address, err := url.ParseRequestURI(raw) // as net/http does it
		if err != nil || findTrick(address.EscapedPath(), address.Path) != "" {
			return
		}
		for name, read := range readers {
			if page := read(address.EscapedPath()); page != address.Path {
				t.Errorf("%s: the rules see %q, and the upstream opens %q", name, address.Path, page)
			}
		}
	})
}
