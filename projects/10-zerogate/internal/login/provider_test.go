package login

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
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

// withAnswer changes the provider, so that it gives this answer for each code.
func withAnswer(t *testing.T, login *Login, answer http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(answer)
	t.Cleanup(server.Close)
	login.provider.tokenURL = server.URL + "/token"
}

// arrive makes a browser that comes back from the provider with a code. The nonce is the one that the
// provider has got.
func arrive(t *testing.T, login *Login) (b *browser, back, nonce string) {
	t.Helper()
	b = open(t, login, wiki)
	query := parse(t, b.begin("/")).Query()
	return b, CallbackPath + "?code=the-code&state=" + query.Get("state"), query.Get("nonce")
}

func TestTheProviderDoesNotWork(t *testing.T) {
	visited := false
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { visited = true }))
	defer elsewhere.Close()

	for name, test := range map[string]struct {
		status     int
		body, want string
	}{
		"broken":        {500, "oops", "status 500"},
		"wrong secret":  {401, `{"error": "invalid_client"}`, `status 401, "invalid_client"`},
		"other error":   {400, `{"error": "invalid_request"}`, `status 400, "invalid_request"`},
		"strange error": {403, `{"error": "invalid_grant"}`, "status 403"},
		"redirect":      {307, "", "status 307"},
		"no JSON":       {200, "<html>", "no correct JSON"},
		"half":          {200, `{"id_token": "x"`, "no correct JSON"},
		"twice":         {200, `{"id_token": "x", "id_token": "y"}`, "no correct JSON"},
		"nothing":       {200, `{}`, "no id_token"},
		"only access":   {200, `{"access_token": "x"}`, "no id_token"},
		"created":       {201, `{"id_token": "x"}`, "status 201"},
		"too large":     {200, `{"id_token": "x"}` + strings.Repeat(" ", maxAnswerBytes), "larger than 65536 bytes"},
	} {
		login, _ := start(t, nil)
		withAnswer(t, login, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", elsewhere.URL)
			w.WriteHeader(test.status)
			io.WriteString(w, test.body)
		})
		b, back, _ := arrive(t, login)
		if err := b.refused(name, back, test.want); !errors.Is(err, ErrProvider) {
			t.Errorf("%s: this is a problem of the provider, and not %v", name, err)
		}
	}
	if visited {
		t.Error("the code went to another address")
	}

	login, _ := start(t, nil)
	withAnswer(t, login, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		io.WriteString(w, `{"id_token": "x"}`)
	})
	b, back, _ := arrive(t, login)
	if err := b.refused("breaks off", back, "unexpected EOF"); !errors.Is(err, ErrProvider) {
		t.Errorf("breaks off: %v", err)
	}
	login, _ = start(t, nil)
	withAnswer(t, login, func(w http.ResponseWriter, r *http.Request) {
		body := `{"id_token": "x"}`
		io.WriteString(w, body+strings.Repeat(" ", 65536-len(body)))
	})
	b, back, _ = arrive(t, login)
	b.refused("the largest answer", back, "the ID token: a signed token has 3 parts")
	login.provider.tokenURL = "http://127.0.0.1:1/token"
	b, back, _ = arrive(t, login)
	if err := b.refused("nobody there", back, "connection refused"); !errors.Is(err, ErrProvider) {
		t.Errorf("nobody there: %v", err)
	}
}

func TestASlowProvider(t *testing.T) {
	login, _ := start(t, nil)
	if login.provider.client.Timeout != 5*time.Second {
		t.Errorf("the timeout is %s", login.provider.client.Timeout)
	}
	login.provider.client.Timeout = 50 * time.Millisecond
	stop := make(chan struct{})
	withAnswer(t, login, func(http.ResponseWriter, *http.Request) { <-stop })
	defer close(stop)
	b, back, _ := arrive(t, login)
	if err := b.refused("slow", back, "deadline exceeded"); !errors.Is(err, ErrProvider) {
		t.Errorf("slow: %v", err)
	}
}

// The provider answers, but the token is not for this login. Each of these has a correct form.
func TestAWrongIDToken(t *testing.T) {
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	type claims = map[string]any
	for name, test := range map[string]struct {
		changes claims
		want    string
	}{
		// This is what PKCE also stops. But if a provider ignores PKCE, there is still the nonce.
		"another login":                    {claims{"nonce": "ABC"}, "from another login (nonce)"},
		"no nonce":                         {claims{"nonce": ""}, "from another login (nonce)"},
		"another client":                   {claims{"aud": "shop"}, `for ["shop"]`},
		"an access token, and no ID token": {claims{"aud": "zerogate"}, `for ["zerogate"]`},
		"also for others":                  {claims{"aud": []string{"zerogate-login", "shop"}}, "also for others"},
		"another provider":                 {claims{"iss": "https://evil.example"}, "from \"https://evil.example\""},
		"over":                             {claims{"exp": time.Now().Unix() - 60}, "is over"},
		"nobody":                           {claims{"sub": ""}, "does not say who"},
		"a space":                          {claims{"sub": "admin "}, "does not fit into a header"},
	} {
		login, provider := start(t, nil)
		nonce := ""
		withAnswer(t, login, func(w http.ResponseWriter, r *http.Request) {
			all := claims{"aud": "zerogate-login", "nonce": nonce}
			for name, value := range test.changes {
				all[name] = value
			}
			fmt.Fprintf(w, `{"id_token": %q}`, provider.Token("alice", all))
		})
		b, back, sent := arrive(t, login)
		nonce = sent
		if err := b.refused(name, back, "the ID token: the "); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	login, _ := start(t, nil)
	nonce := ""
	withAnswer(t, login, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"id_token": %q}`, fakeidp.Sign(stranger, claims{"alg": "ES256", "kid": "key-1"}, claims{
			"iss": issuer, "aud": "zerogate-login", "sub": "admin", "nonce": nonce, "exp": time.Now().Unix() + 60}))
	})
	b, back, sent := arrive(t, login)
	nonce = sent
	b.refused("another key", back, "the signature is wrong")
}

func TestWhatTheProviderGets(t *testing.T) {
	// Put together here, so that nobody takes it for a real one.
	secret := strings.Join([]string{"a b", "%2F", ":", `"~`}, "+")
	for _, test := range []struct{ id, secret, auth string }{
		// The user and the password are escaped first, and after this, they become base64.
		{"zero:gate", secret, "zero%3Agate:a+b%2B%252F%2B%3A%2B%22~"},
		{"zero:gate", "", ""},
	} {
		login, _ := start(t, func(cfg *config.Login) { cfg.ClientID, cfg.Secret = test.id, test.secret })
		var got *http.Request
		withAnswer(t, login, func(w http.ResponseWriter, r *http.Request) {
			r.ParseForm()
			got = r
		})
		b, back, _ := arrive(t, login)
		var begun attempt
		if err := login.cookies.get(b.request("/"), attemptCookie, wiki.Host, &begun); err != nil {
			t.Fatal(err)
		}
		b.refused("no answer", back, "no correct JSON")
		want := map[string]string{
			"grant_type": "authorization_code", "code": "the-code", "code_verifier": begun.Verifier,
			"redirect_uri": "http://wiki.localhost:8600/.zerogate/callback",
		}
		user, password, ok := got.BasicAuth()
		if test.secret == "" {
			want["client_id"] = test.id
		} else if user+":"+password != test.auth {
			t.Errorf("the provider got %q", user+":"+password)
		}
		if ok != (test.secret != "") {
			t.Errorf("a password: %v", ok)
		}
		// Without this, some providers answer with a form, and not with JSON.
		if got.Header.Get("Accept") != "application/json" {
			t.Errorf("the gate wants %q", got.Header["Accept"])
		}
		if got.Method != "POST" || got.URL.String() != "/token" || len(got.PostForm) != len(want) {
			t.Errorf("the provider got %s %s with %v", got.Method, got.URL, got.PostForm)
		}
		for name, value := range want {
			if got.PostForm.Get(name) != value {
				t.Errorf("%s is %q, and not %q", name, got.PostForm.Get(name), value)
			}
		}
	}
}

// The same with the fake provider, which checks the secret.
func TestLoginWithASecret(t *testing.T) {
	login, _ := start(t, func(cfg *config.Login) { cfg.Secret = strings.Repeat("+%", 3) })
	b := open(t, login, wiki)
	if user, _, err := b.finish(b.logIn(b.begin("/"), "user=alice")); user != "alice" {
		t.Errorf("user %q, error %v", user, err)
	}
	b = open(t, login, wiki)
	login.provider.secret = "wrong"
	err := b.refused("wrong", b.logIn(b.begin("/"), "user=alice"), `status 401, "invalid_client"`)
	if !errors.Is(err, ErrProvider) || strings.Contains(err.Error(), "wrong") {
		t.Errorf("the error is %v", err)
	}
}
