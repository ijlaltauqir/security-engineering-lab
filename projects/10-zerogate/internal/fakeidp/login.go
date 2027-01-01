package fakeidp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Client is a program that people can log in to, such as zerogate.
type Client struct {
	ID        string
	Secret    string   // empty if it has none
	Redirects []string // the only addresses that may get a code
}

// grant is what the provider remembers about a code.
type grant struct {
	user, client, redirect, nonce, challenge string
	groups                                   []string // nil if the program did not ask for them
	ends                                     time.Time
}

const loginPage = `<!doctype html><meta charset="utf-8"><title>fakeidp</title>
<h1>Fake login</h1><p>There is no password here. Who do you want to be?</p>
<form method="post"><p>Name: <input name="user" value="alice" autofocus>
Groups: <input name="groups" value="staff"></p>
<button>Log in</button> <button name="deny" value="yes">Refuse</button></form>
`

// Register makes a client known. This is a part of the setup, before the first request.
func (p *Provider) Register(client Client) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clients = append(p.clients, client)
}

func (p *Provider) client(id string) (Client, bool) {
	i := slices.IndexFunc(p.clients, func(client Client) bool { return client.ID == id })
	if i < 0 {
		return Client{}, false
	}
	return p.clients[i], true
}

// authorize shows a form, and sends the browser back with a code. What the program wants is in the
// address. The form goes to the same address, so there is no text of a stranger in the HTML.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	p.mu.Lock()
	defer p.mu.Unlock()
	client, ok := p.client(query.Get("client_id"))
	// Without this check, an attacker could send the code to himself.
	if !ok || !slices.Contains(client.Redirects, query.Get("redirect_uri")) {
		http.Error(w, "fakeidp: I do not know this program, or not this redirect_uri", http.StatusBadRequest)
		return
	}
	scopes := strings.Fields(query.Get("scope"))
	if query.Get("response_type") != "code" || !slices.Contains(scopes, "openid") ||
		query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") == "" {
		http.Error(w, "fakeidp: this must be a login with a code and PKCE", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, loginPage)
		return
	}
	answer := url.Values{"state": {query.Get("state")}}
	if r.PostFormValue("deny") != "" {
		answer.Set("error", "access_denied")
	} else {
		given := grant{
			user: r.PostFormValue("user"), client: client.ID, redirect: query.Get("redirect_uri"),
			nonce: query.Get("nonce"), challenge: query.Get("code_challenge"),
			ends: time.Now().Add(time.Minute),
		}
		if slices.Contains(scopes, "groups") {
			given.groups = strings.Fields(r.PostFormValue("groups"))
		}
		code := rand.Text()
		p.codes[code] = given
		answer.Set("code", code)
	}
	w.Header().Set("Location", query.Get("redirect_uri")+"?"+answer.Encode())
	w.WriteHeader(http.StatusSeeOther)
}

// redeem takes a code and gives the tokens for it.
func (p *Provider) redeem(w http.ResponseWriter, r *http.Request) {
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id = r.PostFormValue("client_id")
	}
	p.mu.Lock()
	client, ok := p.client(id)
	code := r.PostFormValue("code")
	given, known := p.codes[code]
	delete(p.codes, code) // also if it goes wrong: a code is only for one time
	p.mu.Unlock()

	hash := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	switch {
	case !ok || secret != client.Secret:
		reply(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
	case !known || given.client != id || time.Now().After(given.ends),
		given.redirect != r.PostFormValue("redirect_uri"),
		given.challenge != encode(hash[:]):
		reply(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
	default:
		claims := map[string]any{"aud": id, "nonce": given.nonce}
		if given.groups != nil {
			claims["groups"] = given.groups
		}
		reply(w, http.StatusOK, map[string]any{
			"token_type":   "Bearer",
			"expires_in":   300,
			"access_token": p.Token(given.user, nil),
			"id_token":     p.Token(given.user, claims),
		})
	}
}

func reply(w http.ResponseWriter, status int, value map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(must(json.Marshal(value)))
}
