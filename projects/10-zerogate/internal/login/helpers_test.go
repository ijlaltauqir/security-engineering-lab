package login

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/token"
)

const issuer = "https://login.example.com"

var (
	wiki = Site{Host: "wiki.localhost", Origin: "http://wiki.localhost:8600"}
	shop = Site{Host: "shop.localhost", Origin: "http://shop.localhost:8600"}
)

// start makes a Login, and the provider for it. The change makes other settings.
func start(t *testing.T, change func(*config.Login)) (*Login, *fakeidp.Provider) {
	t.Helper()
	provider := fakeidp.New(issuer)
	server := httptest.NewServer(provider)
	t.Cleanup(server.Close)
	cfg := config.Login{
		ClientID:     "zerogate-login",
		AuthorizeURL: config.URL{URL: parse(t, server.URL+"/authorize")},
		TokenURL:     config.URL{URL: parse(t, server.URL+"/token")},
		Session:      config.Duration{Duration: time.Hour},
	}
	if change != nil {
		change(&cfg)
	}
	provider.Register(fakeidp.Client{ID: cfg.ClientID, Secret: cfg.Secret,
		Redirects: []string{wiki.Origin + CallbackPath, shop.Origin + CallbackPath}})
	tokens := token.New(config.Tokens{
		Issuer: issuer, Audience: "zerogate", KeysURL: config.URL{URL: parse(t, server.URL+"/keys")},
		Algorithms:  []string{"ES256"},
		Refresh:     config.Duration{Duration: 5 * time.Minute},
		StaleAfter:  config.Duration{Duration: time.Hour},
		GroupsClaim: "groups",
	}, slog.New(slog.DiscardHandler))
	return New(cfg, tokens, []string{"staff", "admins"}), provider
}

func parse(t *testing.T, address string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// browser keeps the cookies of one host, and goes where it is sent.
type browser struct {
	t       *testing.T
	login   *Login
	site    Site
	cookies map[string]string
}

func open(t *testing.T, login *Login, site Site) *browser {
	return &browser{t: t, login: login, site: site, cookies: map[string]string{}}
}

func (b *browser) request(address string) *http.Request {
	r := httptest.NewRequest("GET", address, nil)
	for name, value := range b.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	return r
}

func (b *browser) take(answer *http.Response) {
	for _, cookie := range answer.Cookies() {
		if cookie.MaxAge < 0 {
			delete(b.cookies, cookie.Name)
		} else {
			b.cookies[cookie.Name] = cookie.Value
		}
	}
}

// begin opens a page without a session. It returns the address of the provider.
func (b *browser) begin(path string) string {
	b.t.Helper()
	w := httptest.NewRecorder()
	if err := b.login.Begin(w, b.site, parse(b.t, path)); err != nil {
		b.t.Fatal(err)
	}
	b.take(w.Result())
	return w.Result().Header.Get("Location")
}

// logIn fills in the form of the provider. It returns the address to which the provider sends us.
func (b *browser) logIn(address, form string) string {
	b.t.Helper()
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	answer, err := client.Post(address, "application/x-www-form-urlencoded", strings.NewReader(form))
	if err != nil {
		b.t.Fatal(err)
	}
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusSeeOther {
		text, _ := io.ReadAll(answer.Body)
		b.t.Fatalf("the provider says %d: %s", answer.StatusCode, text)
	}
	return answer.Header.Get("Location")
}

// finish opens the address from the provider. It returns who it is, and the next address.
func (b *browser) finish(address string) (user, next string, err error) {
	w := httptest.NewRecorder()
	user, err = b.login.Finish(w, b.request(address), b.site)
	b.take(w.Result())
	return user, w.Result().Header.Get("Location"), err
}

func (b *browser) who() (policy.Person, error) {
	return b.login.Who(b.request(b.site.Origin+"/"), b.site.Host)
}

func (b *browser) user() (string, error) {
	who, err := b.who()
	return who.User, err
}

// refused checks that an address from the provider gives an error, and no session.
func (b *browser) refused(name, address, want string) error {
	b.t.Helper()
	user, next, err := b.finish(address)
	if err == nil || !strings.Contains(err.Error(), want) || user != "" || next != "" {
		b.t.Errorf("%s: user %q, next %q, error %v, and not %q", name, user, next, err, want)
	}
	if value, ok := b.cookies[sessionCookie]; ok {
		b.t.Errorf("%s: there is a session: %q", name, value)
	}
	return err
}
