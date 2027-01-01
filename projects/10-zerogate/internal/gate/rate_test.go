package gate

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeca"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
)

// few is a limit that no test reaches by waiting: the next request is possible after one minute.
func few(burst int) config.Rate {
	return config.Rate{PerMinute: 1, Burst: burst, AtOnce: 1000}
}

// from gives a request directly to the gate, without a connection. So it can come from every address.
func (g testGate) from(address, method, path string, headers ...string) *http.Response {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr, r.Host = address, host
	for _, header := range headers {
		name, value, _ := strings.Cut(header, ": ")
		if name == "Host" {
			r.Host = value
			continue
		}
		r.Header.Add(name, value)
	}
	w := httptest.NewRecorder()
	g.gate.ServeHTTP(w, r)
	return w.Result()
}

func startWithRates(t *testing.T, upstream http.Handler, user, stranger config.Rate) (testGate, *fakeidp.Provider) {
	t.Helper()
	provider := fakeidpWithKeys(t)
	return start(t, upstream, func(cfg *config.Config) {
		withTokens(cfg, provider.url)
		cfg.RateLimits = config.RateLimits{User: user, Stranger: stranger}
	}), provider.Provider
}

func TestEachUserHasHisOwnLimit(t *testing.T) {
	upstream := &recorder{}
	gate, provider := startWithRates(t, upstream, few(3), few(100))
	alice, bob := bearer(provider.Token("alice", nil)), bearer(provider.Token("bob", nil))
	for i, want := range []int{200, 200, 200, 429, 429} {
		answer, body := gate.send(get(alice))
		if answer.StatusCode != want {
			t.Errorf("request %d: status %d, and not %d", i, answer.StatusCode, want)
		}
		if want == 429 && (answer.Header.Get("Retry-After") != "60" || !strings.HasPrefix(body, "zerogate: too many requests, so wait a moment (")) {
			t.Errorf("request %d: Retry-After %q, body %q", i, answer.Header.Get("Retry-After"), body)
		}
	}
	// She has a new token, and another computer. But she is still Alice.
	again := bearer(provider.Token("alice", map[string]any{"jti": "another one"}))
	if answer := gate.from("192.0.2.7:1000", "GET", "/", again); answer.StatusCode != 429 {
		t.Errorf("from another computer: status %d", answer.StatusCode)
	}
	if answer, _ := gate.send(get(bob)); answer.StatusCode != 200 {
		t.Errorf("bob: status %d", answer.StatusCode)
	}
	if got := len(upstream.all()); got != 4 {
		t.Errorf("the upstream got %d requests, and not 4", got)
	}
}

// Also what is forbidden counts. Otherwise, a user could try all paths as fast as he likes.
func TestForbiddenRequestsCountToo(t *testing.T) {
	gate, provider := startWithRates(t, &recorder{}, few(4), few(100))
	alice := bearer(provider.Token("alice", nil))
	for i, test := range []struct {
		method, path, host string
		want               int
	}{
		{"GET", "/..;/admin", host, 400}, {"TRACE", "/", host, 501}, {"GET", "/", "evil.example", 421},
		{"GET", "/", host, 200}, {"GET", "/", host, 429}, {"GET", "/", "evil.example", 429},
	} {
		if answer := gate.from("192.0.2.7:1000", test.method, test.path, alice, "Host: "+test.host); answer.StatusCode != test.want {
			t.Errorf("request %d: status %d, and not %d", i, answer.StatusCode, test.want)
		}
	}
}

// Nothing that somebody only says gives him a new share, and the users from his address do not notice it.
func TestAStrangerOnlyHasHisAddress(t *testing.T) {
	gate, provider := startWithRates(t, &recorder{}, few(3), few(10))
	alice := provider.Token("alice", nil)
	lies := [][]string{
		nil,
		{"X-Forwarded-For: 198.51.100.1"}, {"X-Real-Ip: 198.51.100.2"}, {"X-Zerogate-User: bob"},
		{bearer(alice + "x")}, {bearer(alice), bearer(alice)},
		{bearer(provider.Token("bob", map[string]any{"exp": time.Now().Unix() - 100}))},
		{"Authorization: Basic YWxpY2U6eA=="}, {"Host: evil.example"}, {"Cookie: __Host-zerogate-session=x"},
	}
	for i, headers := range lies {
		// Each connection of a client has another port.
		if answer := gate.from(fmt.Sprint("192.0.2.7:", 1000+i), "GET", "/", headers...); answer.StatusCode != 401 && answer.StatusCode != 421 {
			t.Errorf("%q: status %d", headers, answer.StatusCode)
		}
	}
	for _, headers := range lies {
		if answer := gate.from("192.0.2.7:1000", "GET", "/", headers...); answer.StatusCode != 429 {
			t.Errorf("one too many, %q: status %d", headers, answer.StatusCode)
		}
	}
	if answer := gate.from("192.0.2.7:1000", "GET", "/", bearer(alice)); answer.StatusCode != 200 {
		t.Errorf("alice sits next to the attacker, and gets %d", answer.StatusCode)
	}
	if answer := gate.from("192.0.2.8:1000", "GET", "/"); answer.StatusCode != 401 {
		t.Errorf("another stranger gets %d", answer.StatusCode)
	}
}

// For each code, the gate asks the provider. So without a limit, an attacker could attack him through us.
func TestFalseLoginsDoNotFloodTheProvider(t *testing.T) {
	gate, _ := startWithPages(t, &recorder{}, func(cfg *config.Config) { cfg.RateLimits.Stranger = few(5) })
	first := gate.from("192.0.2.7:1000", "GET", "/", page)
	state := mustParse(first.Header.Get("Location")).Query().Get("state")
	attempt := "Cookie: " + cookieOf(t, first, "__Host-zerogate-login")
	for i, want := range []int{400, 400, 400, 400, 429, 429} {
		if answer := gate.from("192.0.2.7:1000", "GET", "/.zerogate/callback?code=x&state="+state, attempt); answer.StatusCode != want {
			t.Errorf("false code %d: status %d, and not %d", i, answer.StatusCode, want)
		}
	}
}

func TestASessionCountsForItsUser(t *testing.T) {
	gate, provider := startWithPages(t, &recorder{}, func(cfg *config.Config) {
		cfg.RateLimits = config.RateLimits{User: few(3), Stranger: few(2)} // 2 are just enough for a login
	})
	session, _ := gate.logIn(provider, "alice", "/")
	// The token and the session are two ways for the same person. And our own pages count, too.
	token := bearer(provider.Token("alice", nil))
	for i, step := range []struct {
		path, header string
		want         int
	}{
		{"/", "Cookie: " + session, 200}, {"/", token, 200}, {"/.zerogate/logout", "Cookie: " + session, 200},
		{"/", "Cookie: " + session, 429}, {"/", token, 429}, {"/.zerogate/logout", "Cookie: " + session, 429},
		{"/.zerogate/x", "", 429}, {"/", page, 429}, // these are strangers again
	} {
		if answer := gate.from("127.0.0.1:1000", "GET", step.path, step.header); answer.StatusCode != step.want {
			t.Errorf("step %d: status %d, and not %d", i, answer.StatusCode, step.want)
		}
	}
}

// Some requests that never end are enough to take everything, also without many of them.
func TestTooManyAtTheSameTime(t *testing.T) {
	wait, arrived := make(chan struct{}), make(chan struct{}, 10)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			arrived <- struct{}{}
			<-wait
		}
	})
	rate := config.Rate{PerMinute: 1000, Burst: 1000, AtOnce: 2}
	gate, provider := startWithRates(t, upstream, rate, rate)
	alice, bob := bearer(provider.Token("alice", nil)), bearer(provider.Token("bob", nil))
	slow := lines("GET /slow HTTP/1.1", "Host: "+host, alice, "", "")
	first, second := gate.dial(), gate.dial()
	io.WriteString(first, slow)
	io.WriteString(second, slow)
	<-arrived
	<-arrived
	for range 3 {
		if answer, _ := gate.send(get(alice)); answer.StatusCode != 429 || answer.Header.Get("Retry-After") != "1" {
			t.Errorf("status %d, Retry-After %q", answer.StatusCode, answer.Header.Get("Retry-After"))
		}
	}
	if answer, _ := gate.send(get(bob)); answer.StatusCode != 200 {
		t.Errorf("bob: status %d", answer.StatusCode)
	}
	// One of them leaves, and does not wait for the answer. Then there is a place again.
	first.Close()
	gate.requests(3) // one line about "too many", bob, and the one who has left
	if answer, _ := gate.send(get(alice)); answer.StatusCode != 200 {
		t.Errorf("there is a place again: status %d", answer.StatusCode)
	}
	close(wait)
	if answer, _, err := readAnswer(second, "GET"); err != nil || answer.StatusCode != 200 {
		t.Errorf("the slow one: %v, error %v", answer, err)
	}
	gate.requests(5)
	// The refused ones have left, too. Otherwise, their places would be lost for ever.
	for range 5 {
		if answer, _ := gate.send(get(alice)); answer.StatusCode != 200 {
			t.Errorf("at the end: status %d", answer.StatusCode)
		}
	}
}

func TestAFloodDoesNotFillTheLog(t *testing.T) {
	gate, provider := startWithRates(t, &recorder{}, few(2), few(2))
	alice := bearer(provider.Token("alice", nil))
	for range 500 {
		gate.from("192.0.2.7:1000", "GET", "/", alice)
		gate.from("192.0.2.7:1000", "GET", "/")
	}
	seen := gate.requests(6)
	if len(seen) != 6 { // for each of both, the 2 normal ones and one about the limit
		t.Fatalf("there are %d lines", len(seen))
	}
	if last := seen[4]; last.User != "alice" || last.Status != 429 || last.Level != "WARN" ||
		last.Problem != "this client sends too many requests" {
		t.Errorf("the log says %+v", last)
	}
	if last := seen[5]; last.User != "" || last.Status != 429 || last.Client != "192.0.2.7:1000" {
		t.Errorf("the log says %+v", last)
	}
}

// A flood that gets its "no" at once comes again at once. Then the service is safe, but the gate has no time
// for the others.
func TestTooManyRequestsBecomeSlow(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, func(cfg *config.Config) {
		cfg.RateLimits.User = config.Rate{PerMinute: 1, Burst: 2, AtOnce: 2}
	})
	real, err := New(settings(t, "http://127.0.0.1:1"), slog.New(slog.DiscardHandler))
	if err != nil || real.penalty != time.Second {
		t.Fatalf("the penalty is %s, error %v", real.penalty, err)
	}
	gate.gate.penalty = penalty // start has switched it off
	began := time.Now()
	want(t, "the first", gate.from("192.0.2.7:1", "GET", "/"), 200)
	if took := time.Since(began); took > penalty/2 {
		t.Errorf("a good request needs %s", took)
	}
	// These 10 wait, but they are not in the way of a good request: there are only 2 places.
	var flood sync.WaitGroup
	began = time.Now()
	gate.gate.users.rates.Allow("address 192.0.2.7") // now there is nothing left
	for range 10 {
		flood.Go(func() { want(t, "one of the flood", gate.from("192.0.2.7:1", "GET", "/"), 429) })
	}
	time.Sleep(penalty / 2)
	if problem, _ := gate.gate.users.enter("address 192.0.2.7"); problem != "this client sends too many requests" {
		t.Errorf("the refused ones have all places: %q", problem)
	}
	flood.Wait()
	if took := time.Since(began); took < penalty || took > 3*penalty {
		t.Errorf("the flood was over after %s", took)
	}
	// Who leaves does not wait.
	ctx, leave := context.WithCancel(t.Context())
	leave()
	r := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
	r.Host, r.RemoteAddr = host, "192.0.2.7:1"
	began = time.Now()
	gate.handle(r)
	if took := time.Since(began); took > penalty/2 {
		t.Errorf("a client has left, and the gate waits %s", took)
	}
}

func TestForWhomARequestCounts(t *testing.T) {
	login, _ := startWithLogin(t, &recorder{})
	open := start(t, &recorder{}, nil)
	for _, test := range []struct {
		gate                  testGate
		address, user, device string
		want                  string
		stranger              bool
	}{
		{login, "192.0.2.7:1", "alice", "laptop-7", "user alice", false},
		{login, "192.0.2.7:1", "", "laptop-7", "address 192.0.2.7", true},
		{open, "192.0.2.7:1", "", "laptop-7", "device laptop-7", false},
		{open, "192.0.2.7:1", "", "", "address 192.0.2.7", false},
		// A name cannot look like the address of somebody else.
		{login, "192.0.2.7:1", "address 192.0.2.8", "", "user address 192.0.2.8", false},
		// With IPv6, one client has 2^64 addresses. The first half says who he is.
		{open, "[2001:db8:1:2:3:4:5:6]:1", "", "", "address 2001:db8:1:2::/64", false},
		{open, "[2001:db8:1:2:ffff::1]:1", "", "", "address 2001:db8:1:2::/64", false},
		{open, "[2001:db8:1:3::1]:1", "", "", "address 2001:db8:1:3::/64", false},
		{open, "[fe80::1%eth0]:1", "", "", "address fe80::/64", false},
		// This is an IPv4 address in the form of IPv6. All of them have the same first half.
		{open, "[::ffff:192.0.2.7]:1", "", "", "address 192.0.2.7", false},
		{open, "@", "", "", "address unknown", false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = test.address
		got, limits := test.gate.gate.caller(r, &exchange{user: test.user, device: test.device})
		if got != test.want {
			t.Errorf("%+v: it counts for %q", test, got)
		}
		if (limits == test.gate.gate.strangers) != test.stranger {
			t.Errorf("%+v: this is the wrong limit", test)
		}
	}
}

// closed says if the gate closes a connection, or if it is still open after a moment.
func closed(t *testing.T, conn net.Conn) bool {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, err := conn.Read(make([]byte, 1))
	return !isTimeout(err)
}

// These clients send nothing, so no request ever counts.
func TestTooManyConnections(t *testing.T) {
	for name, limits := range map[string][2]int{"for one address": {3, 100}, "for all": {3, 3}} {
		gate := start(t, &recorder{}, func(cfg *config.Config) {
			cfg.Limits.ConnectionsPerAddress, cfg.Limits.Connections = limits[0], limits[1]
		})
		open := []net.Conn{gate.dial(), gate.dial(), gate.dial()}
		for range 20 {
			if conn := gate.dial(); !closed(t, conn) {
				t.Errorf("%s: there is a 4th connection", name)
			}
		}
		if got := strings.Count(gate.log.String(), `"msg":"connection"`); got != 1 {
			t.Errorf("%s: %d lines in the log: %s", name, got, gate.log)
		}
		for _, conn := range open {
			if closed(t, conn) {
				t.Errorf("%s: one of the first 3 is closed", name)
			}
		}
		// The others have only waited. They can still send a request, and when one leaves, a new one can come.
		open[0].SetDeadline(time.Now().Add(10 * time.Second))
		io.WriteString(open[0], lines("GET / HTTP/1.1", "Host: "+host, "Connection: close", "", ""))
		if answer, _, err := readAnswer(open[0], "GET"); err != nil || answer.StatusCode != 200 {
			t.Errorf("%s: %v, error %v", name, answer, err)
		}
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if !closed(t, gate.dial()) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: one has left, but nobody can come", name)
			}
		}
	}
}

// fakeConn is a connection from any address.
type fakeConn struct {
	net.Conn
	from   string
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr { return fakeAddr(c.from) }
func (c *fakeConn) Close() error         { c.closed = true; return nil }

type fakeAddr string

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return string(a) }

func TestTheConnectionsOfOthers(t *testing.T) {
	gate := start(t, &recorder{}, func(cfg *config.Config) {
		cfg.Limits.ConnectionsPerAddress, cfg.Limits.Connections = 2, 5
	})
	for i, test := range []struct {
		from string
		good bool
	}{
		{"192.0.2.7:1", true}, {"192.0.2.7:2", true}, {"192.0.2.7:3", false}, {"192.0.2.8:1", true},
		{"[2001:db8::1]:1", true}, {"[2001:db8::2]:1", true}, {"[2001:db8::3]:1", false}, {"192.0.2.9:1", false},
	} {
		conn := &fakeConn{from: test.from}
		gate.gate.countConnection(conn, http.StateNew)
		if conn.closed == test.good {
			t.Errorf("connection %d from %s: closed is %v", i, test.from, conn.closed)
		}
		if conn.closed { // then net/http says so, and the place is free again
			gate.gate.countConnection(conn, http.StateClosed)
		}
		gate.gate.countConnection(conn, http.StateActive) // these mean nothing here
		gate.gate.countConnection(conn, http.StateIdle)
	}
	text := gate.log.String()
	if !strings.Contains(text, `"client":"192.0.2.7:3","problem":"this client has too many`) ||
		!strings.Contains(text, `"client":"192.0.2.9:1","problem":"all clients together have too many`) {
		t.Errorf("the log says %s", text)
	}
}

func TestTooManyConnectionsWithTLS(t *testing.T) {
	c := newCompany(t)
	gate := start(t, &recorder{}, func(cfg *config.Config) {
		c.tls(cfg)
		cfg.Limits.ConnectionsPerAddress = 1
	}).as(c.client(pair(t, c.devices, fakeca.ForClient("laptop-7"))))
	first := gate.dial().(*tls.Conn)
	if err := first.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := gate.dial().(*tls.Conn).Handshake(); err == nil {
		t.Error("there is a second connection")
	}
	io.WriteString(first, get())
	if answer, _, err := readAnswer(first, "GET"); err != nil || answer.StatusCode != 200 {
		t.Errorf("the first one: %v, error %v", answer, err)
	}
}

// Without a login, the certificate says for whom it counts, and not the address.
func TestEachDeviceHasItsOwnLimit(t *testing.T) {
	c := newCompany(t)
	gate := start(t, &recorder{}, func(cfg *config.Config) {
		c.tls(cfg)
		cfg.TLS.RequireClientCertificate = true
		cfg.RateLimits = config.RateLimits{User: few(1), Stranger: few(1)}
	})
	for i, step := range []struct {
		device string
		want   int
	}{{"laptop-7", 200}, {"laptop-7", 429}, {"laptop-8", 200}, {"laptop-8", 429}} {
		with := gate.as(c.client(pair(t, c.devices, fakeca.ForClient(step.device))))
		if answer, _ := with.send(get()); answer.StatusCode != step.want {
			t.Errorf("step %d: %s gets %d, and not %d", i, step.device, answer.StatusCode, step.want)
		}
	}
}
