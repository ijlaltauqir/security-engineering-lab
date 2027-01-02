package gate

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

// startWithLogin runs a gate that only lets in who has a token of the fake provider.
func startWithLogin(t *testing.T, upstream http.Handler) (testGate, *fakeidp.Provider) {
	t.Helper()
	provider := fakeidpWithKeys(t)
	return start(t, upstream, func(cfg *config.Config) { withTokens(cfg, provider.url) }), provider.Provider
}

// idpWithKeys is a fake provider and the address of its keys.
type idpWithKeys struct {
	*fakeidp.Provider
	url string
}

func fakeidpWithKeys(t testing.TB) idpWithKeys {
	t.Helper()
	provider := fakeidp.New("https://login.example.com")
	server := httptest.NewServer(provider)
	t.Cleanup(server.Close)
	return idpWithKeys{provider, server.URL + "/keys"}
}

func withTokens(cfg *config.Config, keysURL string) {
	cfg.WithoutLogin = false
	cfg.Tokens.Issuer = "https://login.example.com"
	cfg.Tokens.Audience = "zerogate"
	cfg.Tokens.KeysURL = config.URL{URL: mustParse(keysURL)}
	cfg.Tokens.GroupsClaim = "groups"
	// Most tests are not about the rules, so here everybody may do everything.
	cfg.Policy = policy.Policy{Rules: []policy.Rule{
		{Name: "all", Effect: "allow", Users: []string{"*"}, Hosts: []string{"*"}},
	}}
}

func bearer(token string) string {
	return "Authorization: Bearer " + token
}

func TestTheUpstreamLearnsWhoItIs(t *testing.T) {
	for _, scheme := range []string{"Bearer", "bearer", "BEARER"} {
		upstream := &recorder{}
		gate, provider := startWithLogin(t, upstream)
		token := provider.Token("alice", nil)
		answer, body := gate.send(get("Authorization: "+scheme+" "+token, "X-Zerogate-User: admin",
			"X_Zerogate_User: admin", "X-Forwarded-User: admin", "Connection: X-Zerogate-User"))
		if answer.StatusCode != 200 || body != "hello" {
			t.Fatalf("status %d, body %q", answer.StatusCode, body)
		}
		got := upstream.only(t)
		if users := got.Header["X-Zerogate-User"]; len(users) != 1 || users[0] != "alice" {
			t.Errorf("the upstream sees the users %q", users)
		}
		for name, values := range got.Header {
			if strings.Contains(strings.Join(values, " "), "admin") {
				t.Errorf("the upstream got %s: %q", name, values)
			}
		}
		// With the token, a bad upstream could be Alice at all other services.
		if values, ok := got.Header["Authorization"]; ok || strings.Contains(strings.Join(values, ""), token) {
			t.Errorf("the upstream got the token: %q", values)
		}
		if line := gate.requests(1)[0]; line.User != "alice" || line.Rule != "all" || line.Problem != "" {
			t.Errorf("the log says %+v", line)
		}
		if strings.Contains(gate.log.String(), token[len(token)-20:]) {
			t.Errorf("the token is in the log: %s", gate.log)
		}
	}
}

func TestWithoutAGoodTokenNobodyComesIn(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithLogin(t, upstream)
	good := provider.Token("alice", nil)
	stranger := fakeidp.New("https://login.example.com") // it says the same name, but has another key

	const invalid = `Bearer error="invalid_token"`
	for i, test := range []struct {
		headers   []string
		challenge string
		problem   string
	}{
		{nil, "Bearer", "there is no token"},
		{[]string{"X-Zerogate-User: alice"}, "Bearer", "there is no token"},
		{[]string{"Cookie: token=" + good}, "Bearer", "there is no token"},
		{[]string{"Authorization: "}, "Bearer", "there is no token"},
		{[]string{"Authorization: Basic YWxpY2U6eA=="}, "Bearer", "there is no token"},
		{[]string{"Authorization: " + good}, "Bearer", "there is no token"},
		{[]string{"Authorization: Bearer"}, invalid, "3 parts"},
		{[]string{"Authorization: Bearer  " + good}, invalid, "header: illegal base64"},
		{[]string{bearer(good + ", Bearer " + good)}, invalid, "this has 5"},
		{[]string{bearer(good), bearer(good)}, invalid, "more than one Authorization"},
		{[]string{bearer(good), "Authorization: Basic YWxpY2U6eA=="}, invalid, "more than one Authorization"},
		{[]string{bearer(stranger.Token("alice", nil))}, invalid, "the signature is wrong"},
		{[]string{bearer(provider.Token("alice", map[string]any{"aud": "shop"}))}, invalid, `for ["shop"]`},
		{[]string{bearer(provider.Token("", nil))}, invalid, "does not say who"},
		{[]string{bearer(provider.Token("alice", map[string]any{"exp": time.Now().Unix() - 100}))}, invalid, "is over"},
	} {
		answer, body := gate.send(get(test.headers...))
		if answer.StatusCode != 401 || answer.Header.Get("WWW-Authenticate") != test.challenge {
			t.Errorf("%q: status %d, %q", test.headers, answer.StatusCode, answer.Header["Www-Authenticate"])
		}
		line := gate.requests(i + 1)[i]
		if line.Status != 401 || line.Level != "WARN" || line.User != "" || !strings.Contains(line.Problem, test.problem) {
			t.Errorf("%q: the log says %+v", test.headers, line)
		}
		// The client does not learn the reason.
		if want := "zerogate: the token is not valid (request " + line.ID + ")\n"; test.challenge == invalid && body != want {
			t.Errorf("%q: the client got %q", test.headers, body)
		}
	}
	// A token in the address would be in every log on the way.
	answer, _ := gate.send(lines("GET /?access_token="+good+" HTTP/1.1", "Host: "+host, "", ""))
	if answer.StatusCode != 401 {
		t.Errorf("a token in the address: status %d", answer.StatusCode)
	}
	// The check comes before the body, so nobody can make work for us without a token.
	answer, _ = gate.send(lines("POST / HTTP/1.1", "Host: "+host, "Content-Length: 99999999", "", ""))
	if answer.StatusCode != 401 {
		t.Errorf("a large body: status %d", answer.StatusCode)
	}
	if len(upstream.all()) != 0 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
}

// One connection can have many requests. The user of the first one is not the user of the next one.
func TestEachRequestIsChecked(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithLogin(t, upstream)
	gate.send(get(bearer(provider.Token("alice", nil))) + get() + get(bearer(provider.Token("bob", nil))))
	log := gate.requests(3)
	if log[0].User != "alice" || log[1].Status != 401 || log[1].User != "" || log[2].User != "bob" {
		t.Errorf("the log says %+v", log)
	}
	if all := upstream.all(); len(all) != 2 || all[1].Header.Get("X-Zerogate-User") != "bob" {
		t.Errorf("the upstream got %d requests", len(all))
	}
}

// The keys are there before the first client is, and they stay fresh also when nobody comes.
func TestTheGateFetchesTheKeysAlone(t *testing.T) {
	gate, _ := startWithLogin(t, &recorder{})
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(gate.log.String(), `"known":["key-1"]`); {
		if time.Now().After(deadline) {
			t.Fatalf("the log says %q", gate.log)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// If we cannot check anybody, this is our problem, and not the one of the client. But he stays outside.
func TestWithoutKeysNobodyComesIn(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, func(cfg *config.Config) { withTokens(cfg, "http://127.0.0.1:1/keys") })
	token := fakeidp.New("https://login.example.com").Token("alice", nil)
	answer, body := gate.send(get(bearer(token)))
	if answer.StatusCode != 503 || !strings.Contains(body, "nobody can be checked at the moment") {
		t.Errorf("status %d, body %q", answer.StatusCode, body)
	}
	if answer, _ := gate.send(get()); answer.StatusCode != 401 {
		t.Errorf("without a token: status %d", answer.StatusCode)
	}
	if len(upstream.all()) != 0 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
}

func TestWithoutALoginThereIsNoUser(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, nil)
	gate.send(get("Authorization: Basic YWxpY2U6eA==", "X-Zerogate-User: admin"))
	got := upstream.only(t).Header
	// Here, the header is not for us, and the upstream can have its own login.
	if got.Get("Authorization") != "Basic YWxpY2U6eA==" {
		t.Errorf("the upstream got %q", got["Authorization"])
	}
	if values, ok := got["X-Zerogate-User"]; ok {
		t.Errorf("the upstream sees the users %q", values)
	}
}
