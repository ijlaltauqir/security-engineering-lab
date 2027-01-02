package gate

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
)

const (
	page       = "Accept: text/html,*/*;q=0.8"
	wantsLogin = "http://login.example.com/authorize?" // here, the tests do not go over the network
)

// startWithPages runs a gate with a login for browsers.
func startWithPages(t *testing.T, upstream http.Handler, change func(*config.Config)) (testGate, *fakeidp.Provider) {
	t.Helper()
	provider := fakeidp.New("https://login.example.com")
	provider.Register(fakeidp.Client{ID: "zerogate-login", Redirects: []string{
		"http://" + host + "/.zerogate/callback", "https://" + host + "/.zerogate/callback",
	}})
	server := httptest.NewServer(provider)
	t.Cleanup(server.Close)
	return start(t, upstream, func(cfg *config.Config) {
		withTokens(cfg, server.URL+"/keys")
		cfg.Login = &config.Login{
			ClientID:     "zerogate-login",
			AuthorizeURL: config.URL{URL: mustParse("http://login.example.com/authorize")},
			TokenURL:     config.URL{URL: mustParse(server.URL + "/token")},
			Session:      config.Duration{Duration: time.Hour},
		}
		if change != nil {
			change(cfg)
		}
	}), provider
}

// cookieOf gives a cookie as the browser sends it back.
func cookieOf(t *testing.T, answer *http.Response, name string) string {
	t.Helper()
	for _, cookie := range answer.Cookies() {
		if cookie.Name == name && cookie.MaxAge >= 0 {
			return name + "=" + cookie.Value
		}
	}
	t.Fatalf("there is no cookie %s in %q", name, answer.Header["Set-Cookie"])
	return ""
}

// logIn goes the whole way with a browser, and returns the cookie of the session.
func (g testGate) logIn(provider http.Handler, user, path string) (session string, last *http.Response) {
	g.t.Helper()
	first, _ := g.send(lines("GET "+path+" HTTP/1.1", "Host: "+host, page, "", ""))
	address := first.Header.Get("Location")
	if first.StatusCode != 302 || !strings.HasPrefix(address, wantsLogin) {
		g.t.Fatalf("status %d, and the browser goes to %q", first.StatusCode, address)
	}
	form := httptest.NewRequest("POST", address, strings.NewReader("user="+user))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	provider.ServeHTTP(w, form)
	back := mustParse(w.Result().Header.Get("Location"))
	last, body := g.send(lines("GET "+back.RequestURI()+" HTTP/1.1", "Host: "+host, page,
		"Cookie: "+cookieOf(g.t, first, "__Host-zerogate-login"), "", ""))
	if last.StatusCode != 302 {
		g.t.Fatalf("status %d: %s", last.StatusCode, body)
	}
	return cookieOf(g.t, last, "__Host-zerogate-session"), last
}

func TestABrowserLogsIn(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithPages(t, upstream, nil)
	session, last := gate.logIn(provider, "alice", "/page?secret=1")
	if next := last.Header.Get("Location"); next != "http://"+host+"/page?secret=1" {
		t.Errorf("after the login, the browser goes to %q", next)
	}
	answer, body := gate.send(get(page, "Cookie: a=1; "+session+"; b=2", "X-Zerogate-User: admin",
		"Authorization: Basic YWRtaW46"))
	if answer.StatusCode != 200 || body != "hello" {
		t.Fatalf("status %d, body %q", answer.StatusCode, body)
	}
	got := upstream.only(t).Header
	if users := got["X-Zerogate-User"]; len(users) != 1 || users[0] != "alice" {
		t.Errorf("the upstream sees the users %q", users)
	}
	// With our cookie, a bad upstream could be Alice until the session is over.
	if cookies := got["Cookie"]; len(cookies) != 1 || cookies[0] != "a=1; b=2" {
		t.Errorf("the upstream got the cookies %q", cookies)
	}
	// "Basic" with the name admin and no password. Some programs believe this behind a proxy.
	if values, ok := got["Authorization"]; ok {
		t.Errorf("the upstream got %q", values)
	}

	log := gate.requests(3)
	for i, want := range []logLine{
		{Level: "INFO", Status: 302, Path: "/page"},
		{Level: "INFO", Status: 302, Path: "/.zerogate/callback", User: "alice"},
		{Level: "WARN", Status: 200, Path: "/", User: "alice"}, // because of X-Zerogate-User
	} {
		line := log[i]
		if line.Level != want.Level || line.Status != want.Status || line.Path != want.Path ||
			line.User != want.User || line.Problem != "" || len(line.ID) != 26 {
			t.Errorf("line %d is %+v", i, line)
		}
	}
	if answer.Header.Get(requestIDHeader) != log[2].ID || last.Header.Get(requestIDHeader) != log[1].ID {
		t.Error("the client got another number than the log")
	}
	for _, secret := range []string{"code=", "state=", "secret=1", session[len(session)-20:]} {
		if strings.Contains(gate.log.String(), secret) {
			t.Errorf("%q is in the log: %s", secret, gate.log)
		}
	}
}

func TestOnlyAPageStartsALogin(t *testing.T) {
	upstream := &recorder{}
	gate, _ := startWithPages(t, upstream, nil)
	for i, test := range []struct {
		request string
		status  int
		problem string
	}{
		{get(page), 302, ""},
		{get("Sec-Fetch-Dest: document"), 302, ""},
		{get("Sec-Fetch-Dest: empty", page), 401, "there is no session"},
		{get("Accept: */*"), 401, "there is no session"},
		{get(page, "Authorization: Basic YWRtaW46"), 302, ""},
		{lines("POST / HTTP/1.1", "Host: "+host, page, "Content-Length: 99999999", "", ""), 401, "there is no session"},
		// He can log in again, but somebody has changed the cookie, or the gate has started new.
		{get(page, "Cookie: __Host-zerogate-session=AAAA"), 302, "not from us"},
		{get("Cookie: __Host-zerogate-session=AAAA"), 401, "not from us"},
		// Who sends a token is a program. It needs an error, and not a page for the login.
		{get(page, "Authorization: Bearer x"), 401, "3 parts"},
		{get(page, "Authorization: Basic eDp4", "Authorization: Basic eDp4"), 401, "more than one"},
	} {
		answer, _ := gate.send(test.request)
		line := gate.requests(i + 1)[i]
		if answer.StatusCode != test.status || line.Status != test.status ||
			!strings.Contains(line.Problem, test.problem) || (line.Problem == "") != (test.problem == "") ||
			(line.Level == "INFO") != (test.problem == "") {
			t.Errorf("%q: status %d, the log says %+v", test.request, answer.StatusCode, line)
		}
		if got := strings.HasPrefix(answer.Header.Get("Location"), wantsLogin); got != (test.status == 302) {
			t.Errorf("%q: the browser goes to %q", test.request, answer.Header.Get("Location"))
		}
		if answer.Header.Get(requestIDHeader) != line.ID {
			t.Errorf("%q: the client got another number than the log", test.request)
		}
		challenge := map[string]string{"there is no session": "Bearer", "not from us": "Bearer"}[test.problem]
		if challenge == "" {
			challenge = `Bearer error="invalid_token"`
		}
		if got := answer.Header.Get("Www-Authenticate"); answer.StatusCode == 401 && got != challenge {
			t.Errorf("%q: the challenge is %q, and not %q", test.request, got, challenge)
		}
	}
	if len(upstream.all()) != 0 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
}

// CSRF: Alice is logged in, and opens the page of an attacker. This page sends a form to the wiki, and
// the browser adds the cookie. The attacker cannot change the last three headers, the browser writes them.
func TestAnotherWebsiteCannotUseTheSession(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithPages(t, upstream, nil)
	session, _ := gate.logIn(provider, "alice", "/")
	post := func(headers ...string) int {
		answer, _ := gate.send(lines(append(append([]string{"POST /transfer HTTP/1.1", "Host: " + host, page,
			"Cookie: " + session, "Content-Length: 0"}, headers...), "", "")...))
		return answer.StatusCode
	}
	for _, headers := range [][]string{
		{"Sec-Fetch-Site: cross-site", "Origin: http://evil.example"},
		{"Sec-Fetch-Site: same-site", "Origin: http://shop.example.com"},
		{"Sec-Fetch-Site: same-site", "Origin: http://" + host + ":9999"},
		// Browsers leave Sec-Fetch-Site out if the address is http:// and not on this computer.
		{"Origin: http://evil.example"},
		{"Origin: http://" + host + ":9999"},
		{"Origin: null"},
	} {
		if status := post(headers...); status != 403 {
			t.Errorf("%q: status %d", headers, status)
		}
	}
	if len(upstream.all()) != 0 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
	line := gate.requests(3)[2]
	if line.Problem != `another website has sent this request with the session of "alice"` || line.User != "" {
		t.Errorf("the log says %+v", line)
	}
	for _, headers := range [][]string{
		{"Sec-Fetch-Site: same-origin", "Origin: http://" + host},
		{"Origin: http://" + host},
	} {
		if status := post(headers...); status != 200 {
			t.Errorf("%q: status %d", headers, status)
		}
	}
	// A link from another website is normal.
	if answer, _ := gate.send(get(page, "Cookie: "+session, "Sec-Fetch-Site: cross-site")); answer.StatusCode != 200 {
		t.Errorf("a link: status %d", answer.StatusCode)
	}
	// A program with a token is no browser, so nobody can use it like this.
	if status := post("Authorization: Bearer "+provider.Token("bob", nil), "Origin: http://evil.example"); status != 200 {
		t.Errorf("with a token: status %d", status)
	}
	if last := upstream.all(); last[len(last)-1].Header.Get("X-Zerogate-User") != "bob" {
		t.Error("the token must win over the cookie")
	}
}

func TestAFalseTokenHasNoSecondChance(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithPages(t, upstream, nil)
	session, _ := gate.logIn(provider, "alice", "/")
	for _, token := range []string{"", "x", provider.Token("alice", map[string]any{"aud": "zerogate-login"})} {
		if answer, _ := gate.send(get(page, "Cookie: "+session, bearer(token))); answer.StatusCode != 401 {
			t.Errorf("%q: status %d", token, answer.StatusCode)
		}
	}
	if len(upstream.all()) != 0 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
}

// For a browser, "//evil.example" is another host. So the answer must have a full address.
func TestTheLoginDoesNotLeadAway(t *testing.T) {
	gate, provider := startWithPages(t, &recorder{}, nil)
	for path, want := range map[string]string{
		"//evil.example/":               "http://" + host + "//evil.example/",
		`/\evil.example/`:               "http://" + host + "/%5Cevil.example/",
		"http://" + host:                "http://" + host + "/",
		"/?next=http://evil.example/#x": "http://" + host + "/?next=http://evil.example/#x",
		"/?\xff":                        "http://" + host + "/",
	} {
		if _, last := gate.logIn(provider, "alice", path); last.Header.Get("Location") != want {
			t.Errorf("%q leads to %q, and not to %q", path, last.Header.Get("Location"), want)
		}
	}
}

func TestALoginThatDoesNotWork(t *testing.T) {
	upstream := &recorder{}
	const callback = "/.zerogate/callback?code=x&state="
	try := func(name string, change func(*config.Config), status int, problem, text string) {
		t.Helper()
		gate, _ := startWithPages(t, upstream, change)
		first, _ := gate.send(get(page))
		state := mustParse(first.Header.Get("Location")).Query().Get("state")
		answer, body := gate.send(lines("GET "+callback+state+" HTTP/1.1", "Host: "+host, page,
			"Cookie: "+cookieOf(t, first, "__Host-zerogate-login"), "", ""))
		line := gate.requests(2)[1]
		if answer.StatusCode != status || line.Status != status || !strings.Contains(line.Problem, problem) ||
			line.Level != "WARN" || line.User != "" {
			t.Errorf("%s: status %d, the log says %+v", name, answer.StatusCode, line)
		}
		// Not the details. And no new login, or the browser could go in circles.
		if body != "zerogate: "+text+" (request "+line.ID+")\n" || answer.Header.Get("Location") != "" {
			t.Errorf("%s: the client got %q, %q", name, body, answer.Header)
		}
	}
	try("a false code", nil, 400, "does not take the code", "the login did not work, so open the first page again")
	try("no provider", func(cfg *config.Config) { cfg.Login.TokenURL.URL = mustParse("http://127.0.0.1:1/token") },
		502, "connection refused", "the identity provider does not work")

	// The provider has a token, but we have no keys to check it.
	provider := fakeidp.New("https://login.example.com")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"id_token": %q}`, provider.Token("alice", nil))
	}))
	defer server.Close()
	try("no keys", func(cfg *config.Config) {
		cfg.Login.TokenURL.URL = mustParse(server.URL)
		cfg.Tokens.KeysURL.URL = mustParse("http://127.0.0.1:1/keys")
	}, 503, "there are no keys", "nobody can be checked at the moment")

	// The browser takes no cookies, or somebody has sent him this address.
	gate, _ := startWithPages(t, upstream, nil)
	if answer, _ := gate.send(lines("GET "+callback+"x HTTP/1.1", "Host: "+host, page, "", "")); answer.StatusCode != 400 ||
		len(answer.Cookies()) != 0 {
		t.Errorf("without a cookie: status %d, %q", answer.StatusCode, answer.Header)
	}
	if len(upstream.all()) != 0 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
}

func TestLogout(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithPages(t, upstream, nil)
	session, _ := gate.logIn(provider, "alice", "/")
	answer, body := gate.send(lines("GET /.zerogate/logout HTTP/1.1", "Host: "+host, "Cookie: "+session, "", ""))
	if answer.StatusCode != 200 || !strings.Contains(body, `<form method="post">`) || len(answer.Cookies()) != 0 ||
		answer.Header.Get("Content-Type") != "text/html; charset=utf-8" ||
		answer.Header.Get("Content-Security-Policy") != "default-src 'none'; form-action 'self'; frame-ancestors 'none'" {
		t.Errorf("the page with the button: status %d, %q, %q", answer.StatusCode, answer.Header, body)
	}
	post := func(origin string) *http.Response {
		answer, _ := gate.send(lines("POST /.zerogate/logout HTTP/1.1", "Host: "+host, "Cookie: "+session,
			"Origin: "+origin, "Content-Length: 0", "", ""))
		return answer
	}
	if answer := post("http://evil.example"); answer.StatusCode != 403 || len(answer.Cookies()) != 0 {
		t.Errorf("from another website: status %d, %q", answer.StatusCode, answer.Header)
	}
	answer = post("http://" + host)
	if cookies := answer.Cookies(); answer.StatusCode != 200 || len(cookies) != 1 || cookies[0].MaxAge >= 0 ||
		cookies[0].Name != "__Host-zerogate-session" {
		t.Errorf("status %d, %q", answer.StatusCode, answer.Header)
	}
	log := gate.requests(5)
	if log[2].Status != 200 || log[3].Status != 403 || log[4].User != "alice" || log[4].Problem != "" {
		t.Errorf("the log says %+v", log[2:])
	}
	if len(upstream.all()) != 0 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
}

// What is below /.zerogate/ is ours, so the upstream cannot make a page that looks like ours.
func TestOurPathsAreNotForTheUpstream(t *testing.T) {
	paths := []string{"/.zerogate/", "/.zerogate/callback", "/.zerogate/%63allback", "/.zerogate/logout", "/.zerogate/x"}
	upstream := &recorder{}
	gate, provider := startWithPages(t, upstream, nil)
	for _, path := range paths {
		for _, method := range []string{"GET", "PUT"} {
			answer, _ := gate.send(lines(method+" "+path+" HTTP/1.1", "Host: "+host, page, "Content-Length: 0",
				bearer(provider.Token("alice", nil)), "", ""))
			if method == "PUT" && answer.StatusCode != 404 {
				t.Errorf("%s %s: status %d", method, path, answer.StatusCode)
			}
		}
	}
	if len(upstream.all()) != 0 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
	// Without a login, they are paths as all others.
	gate, provider = startWithLogin(t, upstream)
	for _, path := range paths {
		gate.send(lines("GET "+path+" HTTP/1.1", "Host: "+host, page, bearer(provider.Token("alice", nil)), "", ""))
	}
	if len(upstream.all()) != len(paths) {
		t.Errorf("%d requests came through, and not %d", len(upstream.all()), len(paths))
	}
}

// The name of the service comes from the settings, and only the port is from the client.
func TestTheAddressForTheWayBack(t *testing.T) {
	gate, _ := startWithPages(t, &recorder{}, nil)
	for header, want := range map[string]string{
		"WIKI.example.com.:8600":              "http://wiki.example.com:8600/.zerogate/callback",
		"wiki.example.com":                    "http://wiki.example.com/.zerogate/callback",
		"wiki.example.com:80@evil.example":    "",
		"wiki.example.com:8600/@evil.example": "",
	} {
		answer, body := gate.send(lines("GET / HTTP/1.1", "Host: "+header, page, "", ""))
		if got := mustParse(answer.Header.Get("Location")).Query().Get("redirect_uri"); got != want {
			t.Errorf("%s: %q, status %d, %s", header, got, answer.StatusCode, body)
		}
	}
}

// A hacked wiki logs in as Mallory, and gives this session to everybody who visits it. Then the log would say that
// it was Mallory, whatever Alice does.
func TestAnUpstreamCannotChangeWhoSomebodyIs(t *testing.T) {
	var stolen string
	gate, provider := startWithPages(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</style.css>; rel=preload")
		w.Header().Add("Set-Cookie", "theme=dark")
		w.Header().Add("Set-Cookie", stolen+"; Path=/; Secure; HttpOnly")
		w.WriteHeader(http.StatusEarlyHints) // all headers go out now, and then again with the answer
		io.WriteString(w, "hello")
	}), nil)
	stolen, _ = gate.logIn(provider, "mallory", "/")
	alice, _ := gate.logIn(provider, "alice", "/")
	before := len(gate.requests(1))

	conn := gate.dial()
	io.WriteString(conn, get(page, "Cookie: "+alice, "Connection: close"))
	data, err := io.ReadAll(conn)
	text := string(data)
	if err != nil || !strings.HasPrefix(text, "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(text, "\r\n\r\nhello") {
		t.Errorf("the client gets %q, error %v", text, err)
	}
	if strings.Contains(text, "zerogate-session") || strings.Count(text, "Set-Cookie: theme=dark\r\n") != 1 {
		t.Errorf("the client gets %q", text)
	}
	// It is a sign that somebody has hacked the wiki.
	line := gate.requests(before + 1)[before]
	if line.Level != "WARN" || line.User != "alice" || line.Status != 200 || line.Problem != "the upstream wanted to write a cookie of the gate" {
		t.Errorf("the log says %+v", line)
	}
}
