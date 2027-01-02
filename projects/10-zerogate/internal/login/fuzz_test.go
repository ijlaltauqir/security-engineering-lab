package login

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

// Two parts of the program read the same header. One looks for the session in it, and the other one deletes the
// session before the upstream gets the header. If they read it differently, a hacked upstream can be Alice.
// SESSION in the text stands for the good cookie, because this one is different in each process.
func FuzzCookies(f *testing.F) {
	for _, header := range []string{
		"", "a=1; b=2", "__Host-zerogate-session=SESSION", "a=1;__Host-zerogate-session=SESSION;b=2",
		"__Host-zerogate-session=SESSION; __Host-zerogate-session=SESSION", `__Host-zerogate-session="SESSION"`,
		"__Host-zerogate-session = SESSION", "a=\"1; __Host-zerogate-session=SESSION\"", "\t__Host-zerogate-session=SESSION",
		"__Host-zerogate-login=SESSION", "a, __Host-zerogate-session=SESSION", "__Host-other=1; _b=2", "=__Host-zerogate-session=SESSION",
	} {
		f.Add(header, "c=3")
	}
	login := &Login{cookies: newJar()}
	w := httptest.NewRecorder()
	alice := session{policy.Person{User: "alice"}, time.Now().Add(24 * time.Hour)}
	if err := login.cookies.put(w, sessionCookie, wiki.Host, alice); err != nil {
		f.Fatal(err)
	}
	good := w.Result().Cookies()[0].Value

	f.Fuzz(func(t *testing.T, first, second string) {
		header := http.Header{"Cookie": {strings.ReplaceAll(first, "SESSION", good), strings.ReplaceAll(second, "SESSION", good)}}
		before := (&http.Request{Header: header}).Cookies()
		if who, err := login.Who(&http.Request{Header: header}, wiki.Host); err == nil {
			ours := slices.DeleteFunc(slices.Clone(before), func(c *http.Cookie) bool { return c.Name != sessionCookie })
			if who.User != "alice" || len(ours) != 1 || ours[0].Value != good {
				t.Errorf("%q, %q: this is %+v", first, second, who)
			}
		}

		RemoveCookies(header)
		// A hacked upstream comes back with what it has got.
		if who, err := login.Who(&http.Request{Header: header}, wiki.Host); err != ErrNobody {
			t.Errorf("%q, %q: the upstream gets %q, and is %q, error %v", first, second, header["Cookie"], who.User, err)
		}
		// All other cookies are still there, in the same order.
		text := func(all []*http.Cookie) (found []string) {
			for _, c := range all {
				if !strings.HasPrefix(c.Name, prefix) {
					found = append(found, c.String())
				}
			}
			return found
		}
		after := (&http.Request{Header: header}).Cookies()
		if !slices.Equal(text(before), text(after)) {
			t.Errorf("%q, %q: before %q, and after %q", first, second, text(before), text(after))
		}
	})
}
