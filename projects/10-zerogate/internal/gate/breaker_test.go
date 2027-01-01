package gate

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

// patient is an upstream that can hang, and counts who comes.
type patient struct {
	hangs   atomic.Bool
	arrived atomic.Int32
}

func (u *patient) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.arrived.Add(1)
	if u.hangs.Load() || r.URL.Path == "/slow" {
		<-r.Context().Done() // the gate leaves after its timeout
		return
	}
	if r.URL.Path == "/broken" {
		w.WriteHeader(http.StatusInternalServerError)
	}
}

// visitor sends a request to the wiki as this user.
type visitor func(user, path string, headers ...string) *http.Response

// startWithBreaker runs a gate with the wiki, and with the shop, which always works. "help" is another name
// for the wiki. Three clients open the breaker, and the pause is one second.
func startWithBreaker(t *testing.T, wiki http.Handler) (testGate, visitor) {
	t.Helper()
	provider := fakeidpWithKeys(t)
	shop := httptest.NewServer(&recorder{})
	t.Cleanup(shop.Close)
	gate := start(t, wiki, func(cfg *config.Config) {
		withTokens(cfg, provider.url)
		cfg.Policy.Rules = append([]policy.Rule{
			{Name: "no admins", Effect: "deny", Users: []string{"*"}, Hosts: []string{"*"}, Paths: []string{"/admin"}},
		}, cfg.Policy.Rules...)
		cfg.Routes = append(cfg.Routes,
			config.Route{Host: "help.example.com", Upstream: cfg.Routes[0].Upstream},
			config.Route{Host: "shop.example.com", Upstream: config.URL{URL: mustParse(shop.URL)}})
		cfg.Breaker = config.Breaker{Clients: 3, Pause: ms(1000)}
		cfg.Timeouts.Answer = ms(150)
	})
	return gate, func(user, path string, headers ...string) *http.Response {
		return gate.from("192.0.2.7:1000", "GET", path, append(headers, bearer(provider.Token(user, nil)))...)
	}
}

func want(t *testing.T, what string, answer *http.Response, status int) {
	t.Helper()
	if answer.StatusCode != status {
		t.Errorf("%s: status %d, and not %d", what, answer.StatusCode, status)
	}
}

func TestAServiceThatHangs(t *testing.T) {
	wiki := &patient{}
	wiki.hangs.Store(true)
	gate, visit := startWithBreaker(t, wiki)
	for _, user := range []string{"alice", "bob", "carol"} {
		want(t, user+" waits", visit(user, "/"), 504)
	}
	began := time.Now()
	for i := range 20 {
		answer := visit(fmt.Sprint("user-", i), "/")
		want(t, "the breaker is open", answer, 503)
		if after := answer.Header.Get("Retry-After"); after != "1" {
			t.Errorf("Retry-After: %q", after)
		}
		if body, _ := io.ReadAll(answer.Body); !strings.HasPrefix(string(body), "zerogate: the service does not answer at the moment (") {
			t.Errorf("body %q", body)
		}
	}
	if took := time.Since(began); took > 800*time.Millisecond {
		t.Errorf("20 requests waited %s for nothing", took)
	}
	if got := wiki.arrived.Load(); got != 3 {
		t.Errorf("the service got %d requests, and not 3", got)
	}
	// It is the same program, so it has the same breaker. The shop is another one.
	want(t, "another name for the wiki", visit("dave", "/", "Host: help.example.com"), 503)
	want(t, "the shop", visit("dave", "/", "Host: shop.example.com"), 200)
	// Who may not see a page does not learn if the service works.
	want(t, "a forbidden page", visit("dave", "/admin"), 403)

	// After the pause, it still hangs, so the breaker stays open.
	time.Sleep(time.Second)
	want(t, "dave tries", visit("dave", "/"), 504)
	want(t, "dave again", visit("dave", "/"), 503)
	// And after the next one, it works.
	wiki.hangs.Store(false)
	time.Sleep(time.Second)
	want(t, "erin tries", visit("erin", "/"), 200)
	for i := range 5 {
		want(t, "everybody can come again", visit(fmt.Sprint("user-", i), "/"), 200)
	}

	changes := []string{}
	for line := range strings.Lines(gate.log.String()) {
		if strings.Contains(line, `"msg":"breaker"`) {
			changes = append(changes, line)
		}
	}
	if len(changes) != 2 || !strings.Contains(changes[0], `"level":"WARN"`) || !strings.Contains(changes[0], `"open":true`) ||
		!strings.Contains(changes[0], "timeout awaiting response headers") || !strings.Contains(changes[0], `"upstream":"http://127.0.0.1:`) ||
		!strings.Contains(changes[1], `"level":"INFO"`) || !strings.Contains(changes[1], `"open":false`) {
		t.Errorf("the log says %q", changes)
	}
}

func TestAServiceThatIsGone(t *testing.T) {
	gate := startAt(t, "http://127.0.0.1:1", func(cfg *config.Config) { cfg.Breaker.Clients = 2 })
	want(t, "the first", gate.from("192.0.2.1:1", "GET", "/"), 502)
	want(t, "the same one again", gate.from("192.0.2.1:2", "GET", "/"), 502)
	want(t, "the second", gate.from("192.0.2.2:1", "GET", "/"), 502)
	answer := gate.from("192.0.2.3:1", "GET", "/")
	want(t, "the third", answer, 503)
	if after := answer.Header.Get("Retry-After"); after != "10" { // the default
		t.Errorf("Retry-After: %q", after)
	}
	for _, line := range gate.requests(4)[3:] {
		if line.Problem != "the breaker is open, because the service does not answer" || line.Level != "WARN" {
			t.Errorf("the log says %+v", line)
		}
	}
}

// The service is fine, but one page is always too slow. Mallory knows it.
func TestOneUserCannotCloseAServiceForEverybody(t *testing.T) {
	wiki := &patient{}
	_, visit := startWithBreaker(t, wiki)
	for range 5 {
		want(t, "the slow page", visit("mallory", "/slow"), 504)
	}
	want(t, "alice", visit("alice", "/"), 200)
}

// None of these is a reason to say that the service does not work.
func TestTheseDoNotOpenTheBreaker(t *testing.T) {
	wiki := &patient{}
	gate := start(t, wiki, func(cfg *config.Config) {
		cfg.Breaker = config.Breaker{Clients: 2, Pause: config.Duration{Duration: time.Minute}}
		cfg.Limits.BodyBytes = 10
	})
	for what, try := range map[string]func(r *http.Request) int{
		"a broken page": func(r *http.Request) int {
			r.URL.Path = "/broken"
			return gate.handle(r)
		},
		"a body that is too large": func(r *http.Request) int {
			r.Method, r.Body, r.ContentLength = "POST", io.NopCloser(strings.NewReader("more than 10 bytes")), -1
			return gate.handle(r)
		},
		// The gate does not know if there would have been an answer.
		"a client who leaves": func(r *http.Request) (status int) {
			ctx, leave := context.WithCancel(t.Context())
			before := wiki.arrived.Load()
			go func() {
				for wiki.arrived.Load() == before {
					time.Sleep(time.Millisecond)
				}
				leave()
			}()
			defer func() {
				if recover() != http.ErrAbortHandler { // this is how the gate closes a connection
					t.Error("it does not end as it should")
				}
			}()
			r.URL.Path = "/slow"
			return gate.handle(r.WithContext(ctx))
		},
	} {
		wanted := map[string]int{"a broken page": 500, "a body that is too large": 413}[what]
		for client := range 5 {
			r := httptest.NewRequest("GET", "/", nil)
			r.Host, r.RemoteAddr = host, fmt.Sprintf("192.0.2.%d:1", client)
			if status := try(r); status != wanted {
				t.Errorf("%s: client %d gets %d", what, client, status)
			}
		}
		want(t, "after "+what, gate.from("192.0.2.9:1", "GET", "/"), 200)
	}
	if strings.Contains(gate.log.String(), `"msg":"breaker"`) {
		t.Errorf("the log says %s", gate.log)
	}
}

// handle gives a request to the gate, and only says the status.
func (g testGate) handle(r *http.Request) int {
	w := httptest.NewRecorder()
	g.gate.ServeHTTP(w, r)
	return w.Code
}
