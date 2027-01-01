package policy

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var encoded = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// findTrick says why a path could mean two things. An example: for us, "/wiki/..;/admin" is something in
// "/wiki". But Tomcat deletes the part after the ';', and opens "/admin".
//
// We could also repair the path, and give the new one to the upstream. But then we must know what each
// upstream does with it. A normal browser sends none of these, so it is simpler to refuse them.
func findTrick(raw, path string) string {
	parts := strings.Split(path, "/")
	switch {
	case !strings.HasPrefix(path, "/"):
		return "it does not begin with '/'"
	case slices.Contains(parts, ".") || slices.Contains(parts, ".."):
		return "there is a '.' or '..' in it"
	case strings.Contains(path, "//"):
		return "there is a part without a name in it"
	case strings.Contains(strings.ToLower(raw), "%2f"):
		return "there is a '/' as %2F in it" // for one program, this is a new folder, and for another one not
	case strings.Contains(path, `\`):
		return `there is a '\' in it` // Windows takes it for a '/'
	case strings.Contains(path, ";"):
		return "there is a ';' in it"
	case encoded.MatchString(path):
		return "it is encoded two times" // and some programs also decode it two times
	case !utf8.ValidString(path) || strings.ContainsFunc(path, unicode.IsControl):
		return "there are bytes in it that are no text" // in C, a zero is the end of the text
	}
	return ""
}
