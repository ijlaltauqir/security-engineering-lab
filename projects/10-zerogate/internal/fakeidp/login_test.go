package fakeidp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const (
	callback = "http://wiki.localhost:8600/.zerogate/callback"
	verifier = "a-text-that-only-the-program-knows-0123456789"
)

func withClient() *Provider {
	p := New("https://login.example.com")
	p.Register(Client{ID: "other", Redirects: []string{"http://other.example/"}})
	p.Register(Client{ID: "gate", Secret: "a:b", Redirects: []string{callback}})
	return p
}

// send makes a request, and changes some values of a good one.
func send(p *Provider, method, path string, query, form url.Values, secret string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path+"?"+query.Encode(), strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		r.SetBasicAuth("gate", url.QueryEscape(secret))
	}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}

func changed(values url.Values, name, value string) url.Values {
	copied := url.Values{}
	for key, old := range values {
		copied[key] = old
	}
	if name != "" {
		copied.Set(name, value)
	}
	return copied
}

func wanted() url.Values {
	hash := sha256.Sum256([]byte(verifier))
	return url.Values{
		"response_type": {"code"}, "client_id": {"gate"}, "redirect_uri": {callback}, "scope": {"openid"},
		"state": {"s-1"}, "nonce": {"n-1"}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(hash[:])},
	}
}

func getCode(t *testing.T, p *Provider) url.Values {
	t.Helper()
	answer := send(p, "POST", "/authorize", wanted(), url.Values{"user": {"alice"}}, "")
	back, err := url.Parse(answer.Header().Get("Location"))
	if err != nil || answer.Code != 303 || !strings.HasPrefix(back.String(), callback+"?") ||
		back.Query().Get("state") != "s-1" || back.Query().Get("code") == "" {
		t.Fatalf("status %d, %q", answer.Code, answer.Header())
	}
	return url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")},
		"redirect_uri": {callback}, "code_verifier": {verifier}}
}

func TestTheWholeLogin(t *testing.T) {
	p := withClient()
	if answer := send(p, "GET", "/authorize", wanted(), nil, ""); answer.Code != 200 ||
		!strings.Contains(answer.Body.String(), `<form method="post">`) {
		t.Errorf("the page: status %d, %s", answer.Code, answer.Body)
	}
	form := getCode(t, p)
	answer := send(p, "POST", "/token", nil, form, "a:b")
	var got map[string]any
	if err := json.Unmarshal(answer.Body.Bytes(), &got); err != nil || answer.Code != 200 {
		t.Fatalf("status %d, error %v", answer.Code, err)
	}
	for name, want := range map[string][2]any{"id_token": {"gate", "n-1"}, "access_token": {"zerogate", nil}} {
		data, err := base64.RawURLEncoding.DecodeString(strings.Split(got[name].(string), ".")[1])
		var claims map[string]any
		if err != nil || json.Unmarshal(data, &claims) != nil || claims["sub"] != "alice" ||
			claims["aud"] != want[0] || claims["nonce"] != want[1] {
			t.Errorf("%s: %s", name, data)
		}
	}
	if answer := send(p, "POST", "/token", nil, form, "a:b"); answer.Code != 400 {
		t.Errorf("the code works two times: status %d", answer.Code)
	}
}

// As at a real provider, the groups are only for a program that asks for them.
func TestGroupsNeedAScope(t *testing.T) {
	p := withClient()
	for scope, want := range map[string]string{
		"openid": "<nil>", "openid email": "<nil>", "openid groups": "[staff]", "groups openid": "[staff]",
	} {
		answer := send(p, "POST", "/authorize", changed(wanted(), "scope", scope), url.Values{"user": {"alice"}, "groups": {"staff"}}, "")
		back, err := url.Parse(answer.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		answer = send(p, "POST", "/token", nil, url.Values{"grant_type": {"authorization_code"},
			"code": {back.Query().Get("code")}, "redirect_uri": {callback}, "code_verifier": {verifier}}, "a:b")
		var got map[string]any
		if err := json.Unmarshal(answer.Body.Bytes(), &got); err != nil || answer.Code != 200 {
			t.Fatalf("%s: status %d, error %v", scope, answer.Code, err)
		}
		data, err := base64.RawURLEncoding.DecodeString(strings.Split(got["id_token"].(string), ".")[1])
		var claims map[string]any
		if err != nil || json.Unmarshal(data, &claims) != nil || fmt.Sprint(claims["groups"]) != want {
			t.Errorf("%s: %s, and not %s", scope, data, want)
		}
	}
}

// The tests of the gate are only worth something if this provider really checks these things.
func TestTheProviderIsStrict(t *testing.T) {
	p := withClient()
	for name, value := range map[string]string{
		"client_id": "unknown", "redirect_uri": "http://evil.example/", "response_type": "token",
		"scope": "groups", "code_challenge": "", "code_challenge_method": "plain",
	} {
		for _, method := range []string{"GET", "POST"} {
			answer := send(p, method, "/authorize", changed(wanted(), name, value), nil, "")
			if answer.Code != 400 || answer.Header().Get("Location") != "" {
				t.Errorf("%s %s=%s: status %d", method, name, value, answer.Code)
			}
		}
	}
	for _, test := range []struct {
		name, value, secret string
		status              int
		want                string
	}{
		{"", "", "wrong", 401, "invalid_client"},
		{"client_id", "gate", "", 401, "invalid_client"},
		{"client_id", "other", "", 400, "invalid_grant"}, // another client has found the code
		{"code", "unknown", "a:b", 400, "invalid_grant"},
		{"code_verifier", "", "a:b", 400, "invalid_grant"},
		{"code_verifier", verifier + "x", "a:b", 400, "invalid_grant"},
		{"redirect_uri", "http://other.example/", "a:b", 400, "invalid_grant"},
	} {
		form := changed(getCode(t, p), test.name, test.value)
		answer := send(p, "POST", "/token", nil, form, test.secret)
		if answer.Code != test.status || !strings.Contains(answer.Body.String(), test.want) {
			t.Errorf("%+v: status %d, %s", test, answer.Code, answer.Body)
		}
	}
	answer := send(p, "POST", "/authorize", wanted(), url.Values{"deny": {"yes"}}, "")
	if got := answer.Header().Get("Location"); got != callback+"?error=access_denied&state=s-1" {
		t.Errorf("after a no: %s", got)
	}
}

func TestACodeIsOnlyGoodForOneMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := withClient()
		for _, test := range []struct {
			wait   time.Duration
			status int
		}{{time.Minute, http.StatusOK}, {time.Minute + 1, http.StatusBadRequest}} {
			form := getCode(t, p)
			time.Sleep(test.wait)
			if answer := send(p, "POST", "/token", nil, form, "a:b"); answer.Code != test.status {
				t.Errorf("after %s: status %d", test.wait, answer.Code)
			}
		}
	})
}
