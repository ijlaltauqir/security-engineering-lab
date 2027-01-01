package login

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
	if err := newJar().put(w, sessionCookie, "wiki", session{User: "alice"}); err != nil {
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
	alice := session{"alice", time.Now().Add(time.Hour)}
	good := cookie(t, mine, sessionCookie, wiki.Host, alice)
	plain := base64.RawURLEncoding.EncodeToString([]byte(`{"User":"admin","Ends":"2999-01-01T00:00:00Z"}`))

	check := func(header string) (string, error) {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Cookie", header)
		return login.User(r, wiki.Host)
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
	good := cookie(t, j, sessionCookie, "wiki", session{User: "alice"})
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
		if err := j.get(r, sessionCookie, "wiki", &s); err == nil || s.User != "" {
			t.Errorf("byte %d: user %q, error %v", i, s.User, err)
		}
	}
}

// With the same nonce two times, somebody with two cookies could calculate things about their content.
func TestTheSameSessionIsNeverTheSameCookie(t *testing.T) {
	j := newJar()
	seen := map[string]bool{}
	for range 100 {
		text := cookie(t, j, sessionCookie, "wiki", session{User: "alice"})
		if nonce := text[:16]; seen[nonce] { // 16 letters are 12 bytes
			t.Fatalf("the nonce %s was there before", nonce)
		} else {
			seen[nonce] = true
		}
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
