package gate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeca"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

// company has the CAs of a company, and the folder where its gate looks for files.
type company struct {
	t                         *testing.T
	folder                    string
	public, devices, internal *fakeca.CA
}

func newCompany(t *testing.T) *company {
	c := &company{t, t.TempDir(), fakeca.New("public"), fakeca.New("devices"), fakeca.New("internal")}
	c.write("devices.pem", c.devices.PEM())
	c.write("internal.pem", c.internal.PEM())
	c.save(c.public, "gate", fakeca.ForServer(host))
	c.save(c.internal, "to-upstream", fakeca.ForClient("zerogate"))
	return c
}

func (c *company) path(name string) string {
	return filepath.Join(c.folder, name)
}

func (c *company) write(name string, data []byte) {
	c.t.Helper()
	if err := os.WriteFile(c.path(name), data, 0o600); err != nil {
		c.t.Fatal(err)
	}
}

func (c *company) save(ca *fakeca.CA, name string, template x509.Certificate) {
	c.t.Helper()
	if err := ca.Save(c.folder, name, template); err != nil {
		c.t.Fatal(err)
	}
}

// tls are the settings for a gate that asks for the certificate of the client, but does not need one.
func (c *company) tls(cfg *config.Config) {
	cfg.TLS = &config.TLS{Certificate: c.path("gate.pem"), Key: c.path("gate.key"), ClientCA: c.path("devices.pem")}
}

func (c *company) upstreamTLS(cfg *config.Config) {
	cfg.UpstreamTLS = &config.UpstreamTLS{
		Certificate: c.path("to-upstream.pem"), Key: c.path("to-upstream.key"), CA: c.path("internal.pem"),
	}
}

// client is somebody who knows the public CA, and who can have a certificate of his own.
func (c *company) client(own ...tls.Certificate) *tls.Config {
	return &tls.Config{RootCAs: poolOf(c.public), ServerName: host, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if len(own) == 0 {
			return &tls.Certificate{}, nil
		}
		// An honest client only sends a certificate if the server knows its CA. An attacker sends what he wants.
		return &own[0], nil
	}}
}

func poolOf(ca *fakeca.CA) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.Certificate)
	return pool
}

func pair(t *testing.T, ca *fakeca.CA, template x509.Certificate, others ...*fakeca.CA) tls.Certificate {
	t.Helper()
	certificate, key := ca.Sign(template)
	for _, other := range others {
		certificate = append(certificate, other.PEM()...)
	}
	made, err := tls.X509KeyPair(certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

func (g testGate) as(client *tls.Config) testGate {
	g.tls = client
	return g
}

// try is like send, but the connection may fail.
func (g testGate) try(request string) (status int, body string, err error) {
	g.t.Helper()
	conn := g.dial()
	defer conn.Close()
	if _, err := io.WriteString(conn, request); err != nil {
		return 0, "", err
	}
	answer, body, err := readAnswer(conn, request)
	if err != nil {
		return 0, "", err
	}
	return answer.StatusCode, body, nil
}

func TestTheClientsComeWithTLS(t *testing.T) {
	c, upstream := newCompany(t), &recorder{}
	gate := start(t, upstream, c.tls)
	client := c.client()
	client.NextProtos = []string{"h2", "http/1.1"}
	conn := gate.as(client).dial().(*tls.Conn)
	io.WriteString(conn, get("X-Forwarded-Proto: http"))
	answer, body, err := readAnswer(conn, "GET")
	if err != nil || answer.StatusCode != 200 || body != "hello" {
		t.Fatalf("answer %v, body %q, error %v", answer, body, err)
	}
	if state := conn.ConnectionState(); state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "http/1.1" {
		t.Errorf("the connection has version %x and protocol %q", state.Version, state.NegotiatedProtocol)
	}
	if proto := upstream.only(t).Header["X-Forwarded-Proto"]; len(proto) != 1 || proto[0] != "https" {
		t.Errorf("the upstream sees %q", proto)
	}

	old := c.client()
	old.MaxVersion = tls.VersionTLS12
	stranger := c.client()
	stranger.RootCAs = poolOf(fakeca.New("public"))
	onlyH2 := c.client()
	onlyH2.NextProtos = []string{"h2"}
	for name, client := range map[string]*tls.Config{"TLS 1.2": old, "another CA": stranger, "only h2": onlyH2} {
		if status, _, err := gate.as(client).try(get()); err == nil {
			t.Errorf("%s: status %d", name, status)
		}
	}
	if answer, _ := gate.send(get()); answer.StatusCode != 400 {
		t.Errorf("without TLS: status %d", answer.StatusCode)
	}
	upstream.only(t) // and none of these came through
}

// The rule wants a device, and the certificate says which one it is.
func TestDevices(t *testing.T) {
	c, upstream := newCompany(t), &recorder{}
	middle := c.devices.Below("devices of one office")
	laptop := fakeca.ForClient("laptop-7")
	over, early, nameless := laptop, laptop, laptop
	over.NotAfter = time.Now().Add(-time.Second)
	early.NotBefore = time.Now().Add(time.Hour)
	nameless.Subject.CommonName = ""
	server := fakeca.ForServer("laptop-7")

	for _, test := range []struct {
		name     string
		own      []tls.Certificate
		optional int // the status if a certificate is not necessary, and 0 if there is no answer
		required int
		device   string
	}{
		{"good", []tls.Certificate{pair(t, c.devices, laptop)}, 200, 200, "laptop-7"},
		{"signed by a CA below ours", []tls.Certificate{pair(t, middle, laptop, middle)}, 200, 200, "laptop-7"},
		{"another device", []tls.Certificate{pair(t, c.devices, fakeca.ForClient("laptop-8"))}, 403, 403, "laptop-8"},
		{"none", nil, 403, 0, ""},
		{"no name", []tls.Certificate{pair(t, c.devices, nameless)}, 403, 403, ""},

		{"the CA between is missing", []tls.Certificate{pair(t, middle, laptop)}, 0, 0, ""},
		{"from another CA with the same name", []tls.Certificate{pair(t, fakeca.New("devices"), laptop)}, 0, 0, ""},
		// Everybody can get a certificate from a public CA.
		{"from the CA of the gate", []tls.Certificate{pair(t, c.public, laptop)}, 0, 0, ""},
		{"over", []tls.Certificate{pair(t, c.devices, over)}, 0, 0, ""},
		{"not good yet", []tls.Certificate{pair(t, c.devices, early)}, 0, 0, ""},
		{"for a server", []tls.Certificate{pair(t, c.devices, server)}, 0, 0, ""},
	} {
		for _, required := range []bool{false, true} {
			provider := fakeidpWithKeys(t)
			gate := start(t, upstream, func(cfg *config.Config) {
				c.tls(cfg)
				cfg.TLS.RequireClientCertificate = required
				withTokens(cfg, provider.url)
				cfg.Policy.Rules[0].Devices = policy.List[string]{"laptop-7"}
			})
			want := test.optional
			if required {
				want = test.required
			}
			status, _, err := gate.as(c.client(test.own...)).try(get(bearer(provider.Token("alice", nil))))
			if status != want || (err == nil) != (want != 0) {
				t.Errorf("%s, required %v: status %d, error %v", test.name, required, status, err)
				continue
			}
			if want == 0 {
				if strings.Contains(gate.log.String(), `"msg":"request"`) {
					t.Errorf("%s: there was a request: %s", test.name, gate.log)
				}
				continue
			}
			if line := gate.requests(1)[0]; line.Device != test.device || line.Status != want {
				t.Errorf("%s: the log says %+v", test.name, line)
			}
		}
	}
	if len(upstream.all()) != 4 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
}

// Without a CA in the settings, the gate must not ask. For Go, no CA means all CAs of this computer.
func TestWithoutAClientCANobodyIsAsked(t *testing.T) {
	c, upstream := newCompany(t), &recorder{}
	gate := start(t, upstream, func(cfg *config.Config) {
		c.tls(cfg)
		cfg.TLS.ClientCA = ""
	})
	client, asked := c.client(), false
	client.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		asked = true
		return &tls.Certificate{}, nil
	}
	if status, _, err := gate.as(client).try(get()); status != 200 || err != nil || asked {
		t.Errorf("status %d, error %v, asked %v", status, err, asked)
	}
	certificate := pair(t, c.devices, fakeca.ForClient("laptop-7"))
	device, err := gate.gate.device(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf}})
	if device != "" || err == nil || !strings.Contains(err.Error(), "there is no CA for it") {
		t.Errorf("device %q, error %v", device, err)
	}
}

// A connection can be older than the newest settings of the company. Here, a CA was stolen.
func TestEachRequestChecksTheCertificateAgain(t *testing.T) {
	c, upstream := newCompany(t), &recorder{}
	gate := start(t, upstream, c.tls)
	client := c.client(pair(t, c.devices, fakeca.ForClient("laptop-7")))
	client.ClientSessionCache = tls.NewLRUClientSessionCache(1) // the next connection can be a shorter one
	conn := gate.as(client).dial()
	reader := bufio.NewReader(conn)
	ask := func() (*http.Response, string) {
		t.Helper()
		io.WriteString(conn, get())
		answer, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer answer.Body.Close()
		body, _ := io.ReadAll(answer.Body)
		return answer, string(body)
	}
	if answer, _ := ask(); answer.StatusCode != 200 {
		t.Fatalf("status %d", answer.StatusCode)
	}
	again := gate.as(client).dial().(*tls.Conn)
	if err := again.Handshake(); err != nil || !again.ConnectionState().DidResume {
		t.Fatalf("this test needs a connection that goes on with an old one: error %v", err)
	}

	c.write("devices.pem", fakeca.New("devices").PEM())
	gate.gate.refresh()
	answer, body := ask()
	if answer.StatusCode != 403 || !answer.Close || !strings.HasPrefix(body, "zerogate: the certificate of this device is not valid (") {
		t.Errorf("the open connection: status %d, close %v, body %q", answer.StatusCode, answer.Close, body)
	}
	if line := gate.requests(2)[1]; line.Status != 403 || line.Device != "" || !strings.Contains(line.Problem, "unknown authority") {
		t.Errorf("the log says %+v", line)
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Errorf("the connection is still open: %v", err)
	}
	if status, _, err := gate.as(client).try(get()); err == nil {
		t.Errorf("a new connection that goes on with the old one: status %d", status)
	}
	if len(upstream.all()) != 1 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
}

// The same check as in the handshake, and it does not trust that the handshake has done it.
func TestTheCheckForEachRequest(t *testing.T) {
	c := newCompany(t)
	cfg := config.Config{WithoutLogin: true}
	c.tls(&cfg)
	gate, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	nameless := fakeca.ForClient("")
	middle := c.devices.Below("devices of one office")
	for _, test := range []struct {
		name   string
		shown  []*x509.Certificate
		device string
		want   string
	}{
		{"none", nil, "", ""},
		{"good", []*x509.Certificate{pair(t, c.devices, fakeca.ForClient("a")).Leaf}, "a", ""},
		{"with the CA between", []*x509.Certificate{pair(t, middle, fakeca.ForClient("a")).Leaf, middle.Certificate}, "a", ""},
		{"without it", []*x509.Certificate{pair(t, middle, fakeca.ForClient("a")).Leaf}, "", "unknown authority"},
		{"only the first one counts", []*x509.Certificate{pair(t, c.public, fakeca.ForClient("a")).Leaf,
			pair(t, c.devices, fakeca.ForClient("a")).Leaf}, "", "unknown authority"},
		{"for a server", []*x509.Certificate{pair(t, c.devices, fakeca.ForServer("a")).Leaf}, "", "incompatible key usage"},
		{"no name", []*x509.Certificate{pair(t, c.devices, nameless).Leaf}, "", "there is no name (CN) in it"},
	} {
		device, err := gate.device(&tls.ConnectionState{PeerCertificates: test.shown})
		if device != test.device || (err == nil) != (test.want == "") || err != nil && !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: device %q, error %v", test.name, device, err)
		}
	}
	if device, err := gate.device(nil); device != "" || err != nil {
		t.Errorf("without TLS: device %q, error %v", device, err)
	}
}

func TestACertificateEndsWhileTheConnectionIsOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCompany(t)
		cfg := config.Config{WithoutLogin: true}
		c.tls(&cfg)
		gate, err := New(cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		template := fakeca.ForClient("laptop-7")
		template.NotAfter = time.Now().Add(time.Hour)
		certificate := pair(t, c.devices, template)
		connection := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf}}
		time.Sleep(time.Hour)
		if device, err := gate.device(connection); device != "laptop-7" || err != nil {
			t.Errorf("in the last second: %q, error %v", device, err)
		}
		time.Sleep(time.Second)
		if device, err := gate.device(connection); device != "" || err == nil || !strings.Contains(err.Error(), "expired") {
			t.Errorf("one second later: %q, error %v", device, err)
		}
	})
}

// Nobody stops the gate for a new certificate, and nobody loses his connection.
func TestANewCertificateForTheGate(t *testing.T) {
	c := newCompany(t)
	gate := start(t, &recorder{}, c.tls).as(c.client())
	serial := func(conn *tls.Conn) string {
		t.Helper()
		io.WriteString(conn, get())
		if answer, _, err := readAnswer(conn, "GET"); err != nil || answer.StatusCode != 200 {
			t.Fatalf("answer %v, error %v", answer, err)
		}
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
	}
	open := gate.dial().(*tls.Conn)
	old := serial(open)
	c.save(c.public, "gate", fakeca.ForServer(host))
	gate.gate.refresh()
	if got := serial(gate.dial().(*tls.Conn)); got == old {
		t.Error("a new connection still gets the old certificate")
	}
	if got := serial(open); got != old {
		t.Error("the open connection has another certificate")
	}
	// Half of a new pair is no reason to stop.
	c.write("gate.key", nil)
	gate.gate.refresh()
	serial(gate.dial().(*tls.Conn))
}

// upstreamWithTLS is a program that speaks only to somebody with a certificate of the internal CA.
func (c *company) upstreamWithTLS(handler http.Handler, own tls.Certificate) *httptest.Server {
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{own}, ClientCAs: poolOf(c.internal), ClientAuth: tls.RequireAndVerifyClientCert,
	}
	server.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	server.StartTLS()
	c.t.Cleanup(server.Close)
	return server
}

func TestTheUpstreamAndTheGateCheckEachOther(t *testing.T) {
	c := newCompany(t)
	good := pair(t, c.internal, fakeca.ForServer("127.0.0.1"))
	for _, test := range []struct {
		name    string
		own     tls.Certificate
		change  func(*config.Config)
		problem string // nothing if it works
	}{
		{"both are right", good, c.upstreamTLS, ""},
		{"the upstream is from another CA", pair(t, fakeca.New("internal"), fakeca.ForServer("127.0.0.1")), c.upstreamTLS, "unknown authority"},
		{"the upstream has another name", pair(t, c.internal, fakeca.ForServer("shop.internal.example")), c.upstreamTLS, "x509: "},
		{"the upstream shows the certificate of a client", pair(t, c.internal, fakeca.ForClient("127.0.0.1")), c.upstreamTLS, "x509: "},
		{"without upstream_tls", good, nil, "unknown authority"},
		{"without a certificate", good, func(cfg *config.Config) {
			cfg.UpstreamTLS = &config.UpstreamTLS{CA: c.path("internal.pem")}
		}, "remote error: tls: "},
	} {
		upstream := &recorder{}
		gate := startAt(t, c.upstreamWithTLS(upstream, test.own).URL, test.change)
		answer, body := gate.send(get())
		line := gate.requests(1)[0]
		if test.problem == "" {
			names := upstream.only(t).TLS.PeerCertificates
			if answer.StatusCode != 200 || body != "hello" || names[0].Subject.CommonName != "zerogate" {
				t.Errorf("%s: status %d, the upstream sees %q", test.name, answer.StatusCode, names[0].Subject)
			}
			continue
		}
		if answer.StatusCode != 502 || !strings.Contains(line.Problem, test.problem) || strings.Contains(body, "x509") || len(upstream.all()) != 0 {
			t.Errorf("%s: status %d, body %q, the log says %+v", test.name, answer.StatusCode, body, line)
		}
	}
}

func TestNewCertificatesForTheUpstream(t *testing.T) {
	c, upstream := newCompany(t), &recorder{}
	server := c.upstreamWithTLS(upstream, pair(t, c.internal, fakeca.ForServer("127.0.0.1")))
	gate := startAt(t, server.URL, c.upstreamTLS)
	gate.send(get())
	gate.send(get())
	c.save(c.internal, "to-upstream", fakeca.ForClient("zerogate"))
	gate.gate.refresh()
	gate.send(get())
	all := upstream.all()
	if len(all) != 3 || all[0].RemoteAddr != all[1].RemoteAddr {
		t.Fatalf("this test needs two requests on one connection, and there are %d", len(all))
	}
	if all[2].RemoteAddr == all[1].RemoteAddr || all[2].TLS.PeerCertificates[0].Equal(all[1].TLS.PeerCertificates[0]) {
		t.Error("the upstream still sees the old certificate")
	}

	// The upstream is hacked, and its CA is not in our file any more.
	c.write("internal.pem", fakeca.New("internal").PEM())
	gate.gate.refresh()
	if answer, _ := gate.send(get()); answer.StatusCode != 502 || len(upstream.all()) != 3 {
		t.Errorf("status %d, and %d requests came through", answer.StatusCode, len(upstream.all()))
	}
}

// The gate looks for new files alone, and it stops when it should.
func TestTheGateLooksForNewCertificates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCompany(t)
		cfg := config.Config{WithoutLogin: true}
		c.tls(&cfg)
		c.upstreamTLS(&cfg)
		ctx, stop := context.WithCancel(t.Context())
		server, err := NewServer(ctx, cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		gate := server.Handler.(*Gate)
		before := [2]any{gate.forClients.Content().Own.Leaf.SerialNumber.String(), gate.transport.Load()}
		now := func() [2]any {
			synctest.Wait()
			return [2]any{gate.forClients.Content().Own.Leaf.SerialNumber.String(), gate.transport.Load()}
		}
		time.Sleep(11 * time.Second)
		if now() != before {
			t.Error("the files are the same, and something has changed")
		}
		c.save(c.public, "gate", fakeca.ForServer(host))
		c.save(c.internal, "to-upstream", fakeca.ForClient("zerogate"))
		time.Sleep(10 * time.Second)
		if after := now(); after[0] == before[0] || after[1] == before[1] {
			t.Errorf("after 10 seconds, there is still something old: %v, and before %v", after, before)
		}
		stop() // If watch did not end now, synctest would find a goroutine that is left over.
	})
}

func TestBadFilesStopTheStart(t *testing.T) {
	c := newCompany(t)
	c.write("empty", nil)
	for _, test := range []struct {
		change func(*config.Config)
		want   string
	}{
		{func(cfg *config.Config) { c.tls(cfg); cfg.TLS.ClientCA = c.path("empty") }, "tls: " + c.path("empty")},
		{func(cfg *config.Config) { c.upstreamTLS(cfg); cfg.UpstreamTLS.CA = c.path("empty") }, "upstream_tls: " + c.path("empty")},
		// A browser would refuse the shop.
		{func(cfg *config.Config) { c.tls(cfg); cfg.Routes[0].Host = "shop.example.com" }, "not shop.example.com"},
	} {
		cfg := config.Config{WithoutLogin: true, Routes: []config.Route{{Host: host, Upstream: config.URL{URL: mustParse("https://127.0.0.1:1")}}}}
		test.change(&cfg)
		server, err := NewServer(t.Context(), cfg, slog.New(slog.DiscardHandler))
		if server != nil || err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("server %v, error %v, and not %q", server, err, test.want)
		}
	}
}

// Who opens a connection and says nothing must not keep it, also if TLS has not begun.
func TestASlowHandshakeEnds(t *testing.T) {
	c := newCompany(t)
	gate := start(t, &recorder{}, func(cfg *config.Config) {
		c.tls(cfg)
		cfg.Timeouts.Header = config.Duration{Duration: 200 * time.Millisecond}
	})
	conn := gate.dial()
	begun := time.Now()
	if _, err := io.Copy(io.Discard, conn); err != nil || time.Since(begun) > 5*time.Second {
		t.Errorf("after %s: error %v", time.Since(begun), err)
	}
}

// With https, a browser that logs in must also come back to https. Otherwise, the code would be readable.
func TestTheLoginStaysInTLS(t *testing.T) {
	c, upstream := newCompany(t), &recorder{}
	gate, provider := startWithPages(t, upstream, c.tls)
	gate = gate.as(c.client())
	session, last := gate.logIn(provider, "alice", "/page")
	if next := last.Header.Get("Location"); next != "https://"+host+"/page" {
		t.Errorf("after the login, the browser goes to %q", next)
	}
	// The form is from our own page, and another website cannot send one.
	form := func(origin string) string {
		return lines("POST /save HTTP/1.1", "Host: "+host, "Origin: "+origin, "Cookie: "+session, "Content-Length: 0", "", "")
	}
	for origin, want := range map[string]int{"https://" + host: 200, "https://evil.example": 403} {
		if answer, _ := gate.send(form(origin)); answer.StatusCode != want {
			t.Errorf("%s: status %d", origin, answer.StatusCode)
		}
	}
	if got := upstream.only(t); got.Header.Get("X-Zerogate-User") != "alice" || bytes.Contains([]byte(got.Header.Get("Cookie")), []byte("zerogate")) {
		t.Errorf("the upstream got %q", got.Header)
	}
}
