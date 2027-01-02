package login

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

// cookie encrypts a value, and gives the text of it.
func cookie(t *testing.T, j jar, name, host string, value any) string {
	t.Helper()
	w := httptest.NewRecorder()
	if err := j.put(w, name, host, value); err != nil {
		t.Fatal(err)
	}
	return w.Result().Cookies()[0].Value
}

func TestTheRulesForTheBrowser(t *testing.T) {
	w := httptest.NewRecorder()
	if err := newJar().put(w, sessionCookie, "wiki", session{Person: policy.Person{User: "alice"}}); err != nil {
		t.Fatal(err)
	}
	header := w.Result().Header.Get("Set-Cookie")
	value, rules, _ := strings.Cut(header, ";")
	// Without Secure and Path=/, a browser does not take a cookie with "__Host-".
	if rules != " Path=/; HttpOnly; Secure; SameSite=Lax" || !strings.HasPrefix(value, "__Host-zerogate-session=") {
		t.Errorf("the header is %q", header)
	}
	// The browser cannot read it.
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, "__Host-zerogate-session="))
	if err != nil || strings.Contains(string(data), "alice") || strings.Contains(string(data), "User") {
		t.Errorf("the cookie is %q, error %v", data, err)
	}
}

func TestOnlyOurCookiesAreGood(t *testing.T) {
	login, _ := start(t, nil)
	mine, other := login.cookies, newJar() // the other one is the gate after a restart
	alice := session{policy.Person{User: "alice"}, time.Now().Add(time.Hour)}
	good := cookie(t, mine, sessionCookie, wiki.Host, alice)
	plain := base64.RawURLEncoding.EncodeToString([]byte(`{"Person":{"User":"admin"},"Ends":"2999-01-01T00:00:00Z"}`))

	check := func(header string) (string, error) {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Cookie", header)
		who, err := login.Who(r, wiki.Host)
		return who.User, err
	}
	if user, err := check("a=1; " + sessionCookie + "=" + good + "; b=2"); user != "alice" || err != nil {
		t.Fatalf("the good one: %q, %v", user, err)
	}
	for name, test := range map[string]struct{ header, want string }{
		"two":            {sessionCookie + "=" + good + "; " + sessionCookie + "=" + good, "more than once"},
		"not encrypted":  {sessionCookie + "=" + plain, "not from us"},
		"not base64":     {sessionCookie + "=a.b", "damaged"},
		"empty":          {sessionCookie + "=", "not from us"},
		"very short":     {sessionCookie + "=AAAA", "not from us"},
		"cut":            {sessionCookie + "=" + good[:len(good)-4], "not from us"},
		"longer":         {sessionCookie + "=" + good + "AAAA", "not from us"},
		"another key":    {sessionCookie + "=" + cookie(t, other, sessionCookie, wiki.Host, alice), "not from us"},
		"another host":   {sessionCookie + "=" + cookie(t, mine, sessionCookie, shop.Host, alice), "not for this service"},
		"another cookie": {sessionCookie + "=" + cookie(t, mine, attemptCookie, wiki.Host, alice), "not from us"},
	} {
		user, err := check(test.header)
		// It is also ErrNobody, so he can log in again. But it is more than this, so it is in the log.
		if user != "" || !errors.Is(err, ErrNobody) || err == ErrNobody || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: user %q, error %v", name, user, err)
		}
	}
	// A name that only looks similar is not our cookie.
	for _, header := range []string{"", "zerogate-session=" + good, attemptCookie + "=" + good} {
		if user, err := check(header); user != "" || err != ErrNobody {
			t.Errorf("%.40q: user %q, error %v", header, user, err)
		}
	}
}

func TestEveryChangeBreaksTheCookie(t *testing.T) {
	j := newJar()
	good := cookie(t, j, sessionCookie, "wiki", session{Person: policy.Person{User: "alice"}})
	sealed, err := base64.RawURLEncoding.DecodeString(good)
	if err != nil {
		t.Fatal(err)
	}
	for i := range sealed {
		changed := append([]byte{}, sealed...)
		changed[i] ^= 1
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: base64.RawURLEncoding.EncodeToString(changed)})
		var s session
		if err := j.get(r, sessionCookie, "wiki", &s); err == nil || s.Person.User != "" {
			t.Errorf("byte %d: user %q, error %v", i, s.Person.User, err)
		}
	}
}

// With the same nonce two times, somebody with two cookies could calculate things about their content.
func TestTheSameSessionIsNeverTheSameCookie(t *testing.T) {
	j := newJar()
	seen := map[string]bool{}
	for range 100 {
		text := cookie(t, j, sessionCookie, "wiki", session{Person: policy.Person{User: "alice"}})
		if nonce := text[:16]; seen[nonce] { // 16 letters are 12 bytes
			t.Fatalf("the nonce %s was there before", nonce)
		} else {
			seen[nonce] = true
		}
	}
}

// A browser throws a larger cookie away and says nothing. Then it would go to the provider again and again.
func TestACookieIsNeverTooLarge(t *testing.T) {
	j := newJar()
	size := func(length int) (int, error) {
		w := httptest.NewRecorder()
		err := j.put(w, sessionCookie, "wiki", strings.Repeat("x", length))
		if err != nil {
			if len(w.Result().Cookies()) != 0 {
				t.Errorf("%d: there is an error and a cookie", length)
			}
			return 0, err
		}
		return len(sessionCookie) + len(w.Result().Cookies()[0].Value), nil
	}
	largest := 0
	for length := 2900; length < 3100; length++ {
		got, err := size(length)
		if err != nil {
			if !strings.Contains(err.Error(), "a browser takes only 4096") {
				t.Errorf("%d: %v", length, err)
			}
			break
		}
		largest = got
	}
	if largest < 4094 || largest > 4096 { // with base64, not every length is possible
		t.Errorf("the largest cookie has %d bytes", largest)
	}
}

func TestRemoveCookies(t *testing.T) {
	for _, test := range []struct {
		lines []string
		want  string
	}{
		{nil, ""},
		{[]string{"a=1; b=2"}, "a=1; b=2"},
		{[]string{"__Host-zerogate-session=x"}, ""},
		{[]string{"a=1; __Host-zerogate-session=x; b=2"}, "a=1; b=2"},
		{[]string{"__Host-zerogate-login=y;a=1;__Host-zerogate-session=x"}, "a=1"},
		{[]string{"a=1", "__Host-zerogate-session=x; b=2"}, "a=1; b=2"},
		{[]string{"__Host-other=1; x__Host-zerogate-session=2; c"}, "__Host-other=1; x__Host-zerogate-session=2; c"},
		{[]string{`q="1 2"; z=a=b`}, `q="1 2"; z=a=b`},
		{[]string{"\ta=1\t;\t__Host-zerogate-session=x"}, "a=1"},
		// A damaged name stays damaged, but ours goes away in every form.
		{[]string{"\u00a0admin=1; \u00a0__Host-zerogate-session=x"}, "\u00a0admin=1"},
	} {
		header := http.Header{}
		for _, line := range test.lines {
			header.Add("Cookie", line)
		}
		RemoveCookies(header)
		if got := strings.Join(header["Cookie"], "|"); got != test.want {
			t.Errorf("%q: %q, and not %q", test.lines, got, test.want)
		}
		if values, ok := header["Cookie"]; ok != (test.want != "") {
			t.Errorf("%q: the header is %q", test.lines, values)
		}
	}
}

func TestRemoveSetCookies(t *testing.T) {
	for _, test := range []struct {
		lines, want []string
	}{
		{nil, nil},
		{[]string{"a=1; Path=/", "b=2"}, []string{"a=1; Path=/", "b=2"}},
		{[]string{"a=1", "__Host-zerogate-session=x; Path=/; Secure", "b=2"}, []string{"a=1", "b=2"}},
		{[]string{"__Host-zerogate-login=; Max-Age=0"}, []string{}},
		{[]string{" \t__Host-zerogate-session=x"}, []string{}},
		{[]string{"=__Host-zerogate-session=x"}, []string{}},
		{[]string{" = __Host-zerogate-session=x"}, []string{}},
		{[]string{"__Host-other=1", "a=__Host-zerogate-session=x"}, []string{"__Host-other=1", "a=__Host-zerogate-session=x"}},
	} {
		header := http.Header{}
		for _, line := range test.lines {
			header.Add("Set-Cookie", line)
		}
		found := RemoveSetCookies(header)
		if !slices.Equal(header["Set-Cookie"], test.want) || found != (len(test.want) < len(test.lines)) {
			t.Errorf("%q: %q, and not %q. Found: %v", test.lines, header["Set-Cookie"], test.want, found)
		}
	}
}
