package login

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

func TestLogin(t *testing.T) {
	login, _ := start(t, nil)
	b := open(t, login, wiki)
	if user, err := b.user(); user != "" || err != ErrNobody {
		t.Fatalf("before the login: %q, %v", user, err)
	}
	back := b.logIn(b.begin("/page?x=1&y=%2F"), "user=alice")
	user, next, err := b.finish(back)
	if err != nil || user != "alice" || next != "http://wiki.localhost:8600/page?x=1&y=%2F" {
		t.Fatalf("user %q, next %q, error %v", user, next, err)
	}
	if _, ok := b.cookies[attemptCookie]; ok || len(b.cookies) != 1 {
		t.Errorf("the cookies are %q", b.cookies)
	}
	if user, err := b.user(); user != "alice" || err != nil {
		t.Errorf("after the login: %q, %v", user, err)
	}
	// The same address again, for example with the button to go back.
	b.cookies = map[string]string{}
	b.refused("again", back, "has not begun in this browser")
}

// The address goes through the browser and stays in its history, so what is in it is not secret.
func TestTheAddressOfTheProvider(t *testing.T) {
	login, _ := start(t, func(cfg *config.Login) {
		cfg.AuthorizeURL.RawQuery = "tenant=7&state=x" // some providers have a part of their own
	})
	b := open(t, login, wiki)
	seen := map[string]bool{}
	for range 3 {
		address := b.begin("/secret-page")
		var begun attempt
		if err := login.cookies.get(b.request(wiki.Origin), attemptCookie, wiki.Host, &begun); err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256([]byte(begun.Verifier))
		query := parse(t, address).Query()
		for name, want := range map[string]string{
			"tenant": "7", "response_type": "code", "client_id": "zerogate-login", "scope": "openid",
			"redirect_uri": "http://wiki.localhost:8600/.zerogate/callback",
			"state":        begun.State, "nonce": begun.Nonce, "code_challenge_method": "S256",
			"code_challenge": base64.RawURLEncoding.EncodeToString(hash[:]),
		} {
			if got := query[name]; len(got) != 1 || got[0] != want {
				t.Errorf("%s is %q, and not %q", name, got, want)
			}
		}
		if len(query) != 9 {
			t.Errorf("there is more in the address: %s", address)
		}
		if strings.Contains(address, begun.Verifier) || strings.Contains(address, "secret-page") {
			t.Errorf("this is too much in the address: %s", address)
		}
		if len(begun.Verifier) < 43 || len(begun.Verifier) > 128 { // RFC 7636
			t.Errorf("the verifier has %d letters", len(begun.Verifier))
		}
		for _, value := range []string{begun.State, begun.Nonce, begun.Verifier} {
			if seen[value] || len(value) < 26 {
				t.Errorf("%q is too short, or was there before", value)
			}
			seen[value] = true
		}
	}
	if login.authorizeURL.RawQuery != "tenant=7&state=x" {
		t.Errorf("the address from the settings has changed: %s", login.authorizeURL)
	}
}

// The groups are for the rules. The session remembers only the ones that a rule names.
func TestTheSessionKnowsTheGroups(t *testing.T) {
	try := func(scopes []string, form string) policy.Person {
		t.Helper()
		login, _ := start(t, func(cfg *config.Login) { cfg.Scopes = scopes })
		b := open(t, login, wiki)
		address := b.begin("/")
		if got, want := parse(t, address).Query().Get("scope"), strings.Join(append([]string{"openid"}, scopes...), " "); got != want {
			t.Errorf("the scope is %q, and not %q", got, want)
		}
		if _, _, err := b.finish(b.logIn(address, form)); err != nil {
			t.Fatal(err)
		}
		who, err := b.who()
		if err != nil {
			t.Fatal(err)
		}
		return who
	}
	known := func(names ...string) policy.Person {
		return policy.Person{User: "alice", Groups: append([]string{}, names...)}
	}
	many := strings.Repeat("another-group-with-a-long-name+", 130)
	for name, test := range map[string]struct {
		scopes []string
		form   string
		want   policy.Person
	}{
		"two":         {[]string{"groups"}, "user=alice&groups=staff+admins", known("staff", "admins")},
		"very many":   {[]string{"groups"}, "user=alice&groups=" + many + "admins", known("admins")},
		"none":        {[]string{"email", "groups"}, "user=alice&groups=", known()},
		"no rule":     {[]string{"groups"}, "user=alice&groups=other", known()},
		"not asked":   {nil, "user=alice&groups=staff", policy.Person{User: "alice", Groups: []string{}, GroupsUnknown: true}},
		"only a mail": {[]string{"email"}, "user=alice&groups=staff", policy.Person{User: "alice", Groups: []string{}, GroupsUnknown: true}},
	} {
		if got := try(test.scopes, test.form); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: %+v, and not %+v", name, got, test.want)
		}
	}
}

// If even these groups are too many, this must be an error, and not a login that the browser forgets.
func TestTooManyGroupsForACookie(t *testing.T) {
	login, _ := start(t, func(cfg *config.Login) { cfg.Scopes = []string{"groups"} })
	names := []string{}
	for i := range 130 {
		names = append(names, fmt.Sprintf("a-group-with-a-long-name-%03d", i))
	}
	login.groups = names
	b := open(t, login, wiki)
	back := b.logIn(b.begin("/"), "user=alice&groups="+strings.Join(names, "+"))
	b.refused("too many groups", back, "a browser takes only 4096")
}

// Login CSRF: the attacker logs in with his own name, but does not open the last address. He sends it
// to Alice. If it worked, she would write her texts into his account.
func TestNobodyGetsTheLoginOfSomebodyElse(t *testing.T) {
	login, _ := start(t, nil)
	mallory := open(t, login, wiki)
	back := mallory.logIn(mallory.begin("/"), "user=mallory")

	open(t, login, wiki).refused("no login", back, "has not begun in this browser")

	alice := open(t, login, wiki)
	address := alice.begin("/")
	alice.refused("her own login", back, "another login (state)")
	for _, state := range []string{"", "&state=", "&state=" + strings.Repeat("A", 26)} {
		alice.refused("another state", CallbackPath+"?code=x"+state, "another login (state)")
	}
	alice.refused("an error", CallbackPath+"?error=x", "another login (state)")
	// This was not the end of her own login.
	if user, _, err := alice.finish(alice.logIn(address, "user=alice")); user != "alice" {
		t.Errorf("user %q, error %v", user, err)
	}
}

// Here, the attacker has the code of Alice, for example from a log. He brings it with his own login,
// so the state is right. But the code only works with the verifier of Alice (PKCE).
func TestAStolenCodeIsWorthNothing(t *testing.T) {
	login, _ := start(t, nil)
	alice, mallory := open(t, login, wiki), open(t, login, wiki)
	code := parse(t, alice.logIn(alice.begin("/"), "user=alice")).Query().Get("code")
	back := parse(t, mallory.logIn(mallory.begin("/"), "user=mallory"))
	query := back.Query()
	query.Set("code", code)
	back.RawQuery = query.Encode()
	err := mallory.refused("stolen", back.String(), "does not take the code")
	if errors.Is(err, ErrProvider) {
		t.Error("this is not a problem of the provider")
	}
	// Everything is used up now, so he cannot try again.
	mallory.refused("again", back.String(), "has not begun in this browser")
}

func TestTheProviderSaysNo(t *testing.T) {
	login, _ := start(t, nil)
	b := open(t, login, wiki)
	b.refused("denied", b.logIn(b.begin("/"), "deny=yes"), `the provider says "access_denied"`)
	if len(b.cookies) != 0 {
		t.Errorf("the login is over, but there are still cookies: %q", b.cookies)
	}
	state := parse(t, b.begin("/")).Query().Get("state")
	b.refused("no code", CallbackPath+"?state="+state, "there is no code")
	// An error wins. And its text is from a stranger, so only a part of it is for the log.
	state = parse(t, b.begin("/")).Query().Get("state")
	err := b.refused("both", CallbackPath+"?code=x&state="+state+"&error="+strings.Repeat("x%0a", 500), `"x\nx\n`)
	if err != nil && len(err.Error()) > 200 {
		t.Errorf("the error has %d letters", len(err.Error()))
	}
}

func TestASessionIsOnlyForOneService(t *testing.T) {
	login, _ := start(t, nil)
	b := open(t, login, wiki)
	if _, _, err := b.finish(b.logIn(b.begin("/"), "user=alice")); err != nil {
		t.Fatal(err)
	}
	b.site = shop
	if user, err := b.user(); user != "" || !errors.Is(err, ErrNobody) || err == ErrNobody {
		t.Errorf("in the shop: %q, %v", user, err)
	}
	// A login that has begun at the wiki cannot end in the shop.
	b = open(t, login, wiki)
	back := b.logIn(b.begin("/"), "user=alice")
	b.site = shop
	b.refused("in the shop", back, "not for this service")
}

// The time comes from inside of the cookie. What the browser does with old cookies proves nothing.
func TestEverythingEnds(t *testing.T) {
	login, _ := start(t, nil)
	synctest.Test(t, func(t *testing.T) {
		b := open(t, login, wiki)
		b.begin("/")
		// The time comes before the state, so a wrong state shows if the time was good.
		time.Sleep(10 * time.Minute)
		b.refused("just in time", CallbackPath+"?code=x&state=x", "another login (state)")
		time.Sleep(time.Nanosecond)
		b.refused("too late", CallbackPath+"?code=x&state=x", "needed too long")

		w := httptest.NewRecorder()
		ends := time.Now().Add(time.Hour)
		if err := login.cookies.put(w, sessionCookie, wiki.Host, session{policy.Person{User: "alice"}, ends}); err != nil {
			t.Fatal(err)
		}
		b.take(w.Result())
		time.Sleep(time.Hour - time.Nanosecond)
		if user, err := b.user(); user != "alice" || err != nil {
			t.Errorf("just before the end: %q, %v", user, err)
		}
		time.Sleep(time.Nanosecond)
		if user, err := b.user(); user != "" || err != ErrNobody {
			t.Errorf("at the end: %q, %v", user, err)
		}
	})
}

func TestTheSessionHasTheLengthOfTheSettings(t *testing.T) {
	login, _ := start(t, func(cfg *config.Login) { cfg.Session.Duration = 7 * time.Minute })
	b := open(t, login, wiki)
	before := time.Now()
	if _, _, err := b.finish(b.logIn(b.begin("/"), "user=alice")); err != nil {
		t.Fatal(err)
	}
	var s session
	if err := login.cookies.get(b.request("/"), sessionCookie, wiki.Host, &s); err != nil {
		t.Fatal(err)
	}
	if length := s.Ends.Sub(before); length < 7*time.Minute || length > 8*time.Minute {
		t.Errorf("the session has %s", length)
	}
}

func TestLogout(t *testing.T) {
	login, _ := start(t, nil)
	b := open(t, login, wiki)
	if _, _, err := b.finish(b.logIn(b.begin("/"), "user=alice")); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	login.Logout(w)
	b.take(w.Result())
	if user, err := b.user(); user != "" || err != ErrNobody {
		t.Errorf("after the logout: %q, %v", user, err)
	}
	// A browser refuses to delete a cookie with this name if these are not there.
	if header := w.Result().Header.Get("Set-Cookie"); header !=
		"__Host-zerogate-session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax" {
		t.Errorf("the header is %q", header)
	}
}

// Who can choose where somebody lands after a login can send him to a false login page.
func TestTheWayBackStaysHere(t *testing.T) {
	long := "/" + strings.Repeat("a", maxPathBytes-1)
	for _, test := range []struct {
		address url.URL
		want    string
	}{
		{url.URL{Path: "/"}, "/"},
		{url.URL{Path: "/a b", RawQuery: "q=1&r=%20"}, "/a%20b?q=1&r=%20"},
		{url.URL{Path: "/a/b", RawPath: "/a%2Fb"}, "/a%2Fb"},
		{url.URL{Path: "/ü"}, "/%C3%BC"},
		{url.URL{Path: "/", RawQuery: "x=~!"}, "/?x=~!"},
		{url.URL{Scheme: "http", Host: "evil.example", Path: "/x"}, "/x"},
		// Alone, a browser would take these for another host. Behind our origin, they are a path.
		{url.URL{Path: "//evil.example/"}, "//evil.example/"},
		{url.URL{Path: `/\evil.example/`}, "/%5Cevil.example/"},
		// Behind "http://wiki.localhost", these would change the host.
		{url.URL{Path: "@evil.example/"}, "/"},
		{url.URL{Path: ".evil.example/"}, "/"},
		{url.URL{Path: "*"}, "/"},
		{url.URL{Path: ""}, "/"},
		{url.URL{RawQuery: "x=1"}, "/"},
		// Go takes these bytes from a client, but they are not for a header.
		{url.URL{Path: "/", RawQuery: "x=\xff"}, "/"},
		{url.URL{Path: "/", RawQuery: "x=ü"}, "/"},
		{url.URL{Path: "/", RawQuery: "x= "}, "/"},
		{url.URL{Path: "/", RawQuery: "x=1\r\nSet-Cookie: a=b"}, "/"},
		{url.URL{Path: "/", RawQuery: "x=\x7f"}, "/"},
		{url.URL{Path: "/", RawQuery: `x=\`}, "/"},
		{url.URL{Path: "/", RawQuery: `x="`}, "/"},
		// The cookie would be too large for the browser.
		{url.URL{Path: long}, long},
		{url.URL{Path: long + "a"}, "/"},
	} {
		if got := pathOf(&test.address); got != test.want {
			t.Errorf("%q: %q, and not %q", &test.address, got, test.want)
		}
	}
}

// A browser throws a larger cookie away, and then nobody could log in with such an address.
func TestTheCookieIsNeverTooLarge(t *testing.T) {
	login, _ := start(t, nil)
	for char := ' '; char <= '~'; char++ {
		b := open(t, login, wiki)
		b.take(begin(t, login, &url.URL{Path: "/", RawQuery: strings.Repeat(string(char), maxPathBytes-2)}))
		if size := len(attemptCookie) + len(b.cookies[attemptCookie]); size > 4096 || size < 300 {
			t.Errorf("%q: the cookie has %d bytes", char, size)
		}
	}
}

func begin(t *testing.T, login *Login, wanted *url.URL) *http.Response {
	t.Helper()
	w := httptest.NewRecorder()
	if err := login.Begin(w, wiki, wanted); err != nil {
		t.Fatal(err)
	}
	return w.Result()
}

func TestIsPage(t *testing.T) {
	const accept = "text/html,application/xhtml+xml,*/*;q=0.8"
	for _, test := range []struct {
		method, dest, accept string
		want                 bool
	}{
		{"GET", "document", accept, true},
		{"GET", "", accept, true},
		{"GET", "", "*/*", false}, // curl
		{"GET", "", "", false},
		{"GET", "empty", accept, false}, // fetch in a script
		{"GET", "image", accept, false},
		{"GET", "iframe", accept, false}, // the provider does not want to be in a frame
		{"POST", "document", accept, false},
		{"HEAD", "document", accept, false},
	} {
		r := httptest.NewRequest(test.method, "/", nil)
		if test.dest != "" {
			r.Header.Set("Sec-Fetch-Dest", test.dest)
		}
		r.Header.Set("Accept", test.accept)
		if got := IsPage(r); got != test.want {
			t.Errorf("%+v: %v", test, got)
		}
	}
}

func TestTheAnswerIsNotForACache(t *testing.T) {
	login, _ := start(t, nil)
	answer := begin(t, login, &url.URL{Path: "/"})
	if answer.StatusCode != http.StatusFound || answer.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("status %d, %q", answer.StatusCode, answer.Header)
	}
}
