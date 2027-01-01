package fakeidp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func ask(t *testing.T, p *Provider, method, path, form string) string {
	t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	answer := httptest.NewRecorder()
	p.ServeHTTP(answer, request)
	if answer.Code != http.StatusOK {
		return fmt.Sprint(answer.Code)
	}
	return answer.Body.String()
}

// The last two keys are public. So a token survives one change of the key, and not two.
func TestRotate(t *testing.T) {
	p := New("https://login.example.com")
	for _, want := range []string{"[key-1]", "[key-2 key-1]", "[key-3 key-2]"} {
		text := ask(t, p, "GET", "/keys", "")
		var set struct{ Keys []map[string]string }
		if err := json.Unmarshal([]byte(text), &set); err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, key := range set.Keys {
			names = append(names, key["kid"])
		}
		if fmt.Sprint(names) != want {
			t.Errorf("the keys are %v, and not %s", names, want)
		}
		if strings.Contains(text, `"d"`) {
			t.Error("the private key is public")
		}
		ask(t, p, "POST", "/rotate", "")
	}
}

func TestToken(t *testing.T) {
	p := New("https://login.example.com")
	text := ask(t, p, "POST", "/token", "user=alice&audience=shop&seconds=-60")
	data, err := base64.RawURLEncoding.DecodeString(strings.Split(text, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Iss, Aud, Sub string
		Exp           int64
	}
	if err := json.Unmarshal(data, &claims); err != nil {
		t.Fatal(err)
	}
	over := time.Now().Unix() - claims.Exp
	if claims.Iss != "https://login.example.com" || claims.Aud != "shop" || claims.Sub != "alice" ||
		over < 60 || over > 70 {
		t.Errorf("the claims are %+v", claims)
	}
	// Without "groups", the token says nothing about them. If it is empty, he is in none.
	for form, want := range map[string]string{
		"user=a": "<nil>", "user=a&groups=": "[]", "user=a&groups=staff+admins": "[staff admins]",
	} {
		data, err := base64.RawURLEncoding.DecodeString(strings.Split(ask(t, p, "POST", "/token", form), ".")[1])
		var claims map[string]any
		if err != nil || json.Unmarshal(data, &claims) != nil || fmt.Sprint(claims["groups"]) != want {
			t.Errorf("%s: %s, and not %s", form, data, want)
		}
	}
	// A GET would leave the name in the logs, and a link could do it.
	if got := ask(t, p, "GET", "/token?user=alice", ""); got != "404" {
		t.Errorf("GET: %s", got)
	}
}
