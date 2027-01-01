// Package login is for people with a browser. It sends them to the identity provider, and when they come
// back, it gives them a cookie. This is OpenID Connect, with a code and PKCE.
package login

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/token"
)

const (
	// CallbackPath is where the provider sends the browser after the login. The provider must know
	// this address for each service, and refuses all others.
	CallbackPath = "/.zerogate/callback"

	loginTime    = 10 * time.Minute // for a password, and maybe a code from the phone
	maxPathBytes = 2000             // so that the cookie is not too large
)

// ErrNobody means that there is no session, or that it is over. This happens to everybody. If there is
// more in the error than only this, something is wrong with the cookie.
var ErrNobody = errors.New("there is no session")

// Login sends people to one provider, and knows their sessions.
type Login struct {
	provider     *provider
	clientID     string
	authorizeURL *url.URL
	scope        string
	length       time.Duration
	groups       []string // the ones that a session remembers
	tokens       *token.Verifier
	cookies      jar
}

// New makes a Login from checked settings. The Verifier has the keys of the provider, and the groups are
// all that a rule asks for.
func New(cfg config.Login, tokens *token.Verifier, groups []string) *Login {
	return &Login{
		provider:     newProvider(cfg),
		clientID:     cfg.ClientID,
		authorizeURL: cfg.AuthorizeURL.URL,
		scope:        strings.Join(append([]string{"openid"}, cfg.Scopes...), " "),
		length:       cfg.Session.Duration,
		groups:       groups,
		tokens:       tokens,
		cookies:      newJar(),
	}
}

// Site is the service that the browser wants to see.
type Site struct {
	Host   string // the name from the settings
	Origin string // what the browser has in front of the path, like "http://wiki.localhost:8600"
}

// attempt is a login that has begun. The browser keeps it in a cookie until it comes back.
type attempt struct {
	State    string // shows that the same browser comes back
	Nonce    string // shows that the token is the answer to this login
	Verifier string // shows that who brings the code has also begun the login (PKCE)
	Path     string // the page that he wanted to see
	Ends     time.Time
}

// session is somebody who has logged in.
type session struct {
	Person policy.Person
	Ends   time.Time
}

// Begin sends the browser to the provider.
func (l *Login) Begin(w http.ResponseWriter, site Site, wanted *url.URL) error {
	begun := attempt{
		State:    rand.Text(), // 130 random bits
		Nonce:    rand.Text(),
		Verifier: rand.Text() + rand.Text(), // it must have 43 letters or more
		Path:     pathOf(wanted),
		Ends:     time.Now().Add(loginTime),
	}
	// The address of the provider goes through the browser, and is in its history. So there is only
	// the hash of the verifier in it. The verifier itself comes later, directly from us.
	challenge := sha256.Sum256([]byte(begun.Verifier))
	address := *l.authorizeURL
	query := address.Query()
	for name, value := range map[string]string{
		"response_type":         "code",
		"client_id":             l.clientID,
		"redirect_uri":          site.Origin + CallbackPath,
		"scope":                 l.scope, // "openid" alone is only who it is
		"state":                 begun.State,
		"nonce":                 begun.Nonce,
		"code_challenge":        base64.RawURLEncoding.EncodeToString(challenge[:]),
		"code_challenge_method": "S256",
	} {
		query.Set(name, value)
	}
	address.RawQuery = query.Encode()

	if err := l.cookies.put(w, attemptCookie, site.Host, begun); err != nil {
		return err
	}
	redirect(w, address.String())
	return nil
}

// Finish is for the browser that comes back from the provider with a code. If everything is right, it
// gets a session, and goes to the page that it wanted to see.
func (l *Login) Finish(w http.ResponseWriter, r *http.Request, site Site) (user string, err error) {
	var begun attempt
	if err := l.cookies.get(r, attemptCookie, site.Host, &begun); err != nil {
		return "", fmt.Errorf("the login has not begun in this browser: %w", err)
	}
	if time.Now().After(begun.Ends) {
		return "", errors.New("the login has needed too long")
	}
	// Without this, an attacker could begin a login with his own name, and send the last address of it
	// to somebody else. This person would be the attacker, and maybe write something secret there.
	answer := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(answer.Get("state")), []byte(begun.State)) != 1 {
		return "", errors.New("this is the end of another login (state)")
	}
	// It is the right one, so from here on it is used up, also if something goes wrong.
	setCookie(w, attemptCookie, "", -1)

	if problem := answer.Get("error"); problem != "" {
		return "", fmt.Errorf("the provider says %.60q", problem)
	}
	code := answer.Get("code")
	if code == "" {
		return "", errors.New("there is no code")
	}
	idToken, err := l.provider.redeem(r.Context(), code, begun.Verifier, site.Origin+CallbackPath)
	if err != nil {
		return "", err
	}
	who, err := l.tokens.VerifyLogin(idToken, l.clientID, begun.Nonce)
	if err != nil {
		return "", fmt.Errorf("the ID token: %w", err)
	}
	// Some people are in a hundred groups, and a cookie has only a little space. So it has only the
	// groups that make a difference.
	who.Groups = slices.DeleteFunc(who.Groups, func(name string) bool { return !slices.Contains(l.groups, name) })
	if err := l.cookies.put(w, sessionCookie, site.Host, session{who, time.Now().Add(l.length)}); err != nil {
		return "", err
	}
	redirect(w, site.Origin+begun.Path)
	return who.User, nil
}

// Who says who sends a request with a session cookie.
func (l *Login) Who(r *http.Request, host string) (policy.Person, error) {
	var s session
	switch err := l.cookies.get(r, sessionCookie, host, &s); {
	case errors.Is(err, errNoCookie):
		return policy.Person{}, ErrNobody
	case err != nil:
		return policy.Person{}, fmt.Errorf("%w: %w", ErrNobody, err)
	// The time is inside of the cookie. What the browser does with old cookies proves nothing.
	case !time.Now().Before(s.Ends):
		return policy.Person{}, ErrNobody
	}
	return s.Person, nil
}

// Logout deletes the session in this browser.
func (l *Login) Logout(w http.ResponseWriter) {
	setCookie(w, sessionCookie, "", -1)
}

// IsPage says if a browser opens a page, so that it makes sense to send it to the provider. A script or
// an image could do nothing with the page for the login, and a form would lose what is in it.
func IsPage(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if kind := r.Header.Get("Sec-Fetch-Dest"); kind != "" {
		return kind == "document"
	}
	// Browsers leave it out if the address is http:// and not on this computer.
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// pathOf gives the part of the address that comes after the origin. What is strange becomes "/".
func pathOf(address *url.URL) string {
	path := address.EscapedPath()
	if address.RawQuery != "" {
		path += "?" + address.RawQuery
	}
	// JSON writes '"' and '\' as two bytes, and then the cookie could be too large.
	strange := strings.ContainsFunc(path, func(char rune) bool {
		return char <= ' ' || char > '~' || char == '"' || char == '\\'
	})
	// It comes behind "http://wiki.localhost". Without the '/', "@evil.example" would be the host.
	if !strings.HasPrefix(path, "/") || strange || len(path) > maxPathBytes {
		return "/"
	}
	return path
}

// redirect sends the browser to another address. It is always a full one, because for a browser,
// "//evil.example" alone is another host, and not a path.
func redirect(w http.ResponseWriter, address string) {
	w.Header().Set("Location", address)
	w.Header().Set("Cache-Control", "no-store") // there are cookies in this answer
	w.WriteHeader(http.StatusFound)
}
