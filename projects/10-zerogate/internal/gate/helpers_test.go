package gate

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
)

const host = "wiki.example.com"

// safeBuffer takes the log. The server writes it while the test reads it.
type safeBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.String()
}

// testGate is a real server on a real port. The tests speak to it with bytes, because the HTTP
// client of Go refuses to send what an attacker would send.
type testGate struct {
	t    *testing.T
	addr string
	log  *safeBuffer
	gate *Gate
	tls  *tls.Config // how the client speaks to a gate with https, or nil
}

// start runs a gate in front of an upstream. The change makes other settings of the usual ones.
func start(t *testing.T, upstream http.Handler, change func(*config.Config)) testGate {
	t.Helper()
	behind := httptest.NewServer(upstream)
	t.Cleanup(behind.Close)
	return startAt(t, behind.URL, change)
}

// settings are the defaults for one upstream. Only the limits for one client are much higher, because most
// tests are not about them, and all come from the same address.
func settings(t testing.TB, upstream string) config.Config {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(
		`{"without_login": true, "routes": [{"host": %q, "upstream": %q}]}`, host, upstream)))
	if err != nil {
		t.Fatal(err)
	}
	many := config.Rate{PerMinute: 1_000_000, Burst: 1_000_000, AtOnce: 1_000_000}
	cfg.RateLimits = config.RateLimits{User: many, Stranger: many}
	cfg.Limits.Connections, cfg.Limits.ConnectionsPerAddress = 1_000_000, 1_000_000
	return cfg
}

func startAt(t *testing.T, upstream string, change func(*config.Config)) testGate {
	t.Helper()
	cfg := settings(t, upstream)
	if change != nil {
		change(&cfg)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log := &safeBuffer{}
	gate, err := New(cfg, slog.New(slog.NewJSONHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gate.Close() })
	server := gate.NewServer(t.Context())
	gate.penalty = 0 // otherwise, the tests with many requests would need minutes
	if server.TLSConfig != nil {
		go server.ServeTLS(listener, "", "")
	} else {
		go server.Serve(listener)
	}
	t.Cleanup(func() { server.Close() })
	return testGate{t: t, addr: listener.Addr().String(), log: log, gate: gate}
}

func (g testGate) dial() net.Conn {
	g.t.Helper()
	conn, err := net.Dial("tcp", g.addr)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if g.tls != nil {
		return tls.Client(conn, g.tls)
	}
	return conn
}

// lines makes a request of its lines. The body, if there is one, comes after an empty line.
func lines(all ...string) string {
	return strings.Join(all, "\r\n")
}

// get is a normal request with more headers.
func get(headers ...string) string {
	return lines(append(append([]string{"GET / HTTP/1.1", "Host: " + host}, headers...), "", "")...)
}

// send writes the bytes of a request, and reads one answer with its body.
func (g testGate) send(request string) (*http.Response, string) {
	g.t.Helper()
	conn := g.dial()
	if _, err := io.WriteString(conn, request); err != nil {
		g.t.Fatal(err)
	}
	answer, body, err := readAnswer(conn, request)
	if err != nil {
		g.t.Fatalf("%.200q: %v", request, err)
	}
	return answer, body
}

func readAnswer(conn net.Conn, request string) (*http.Response, string, error) {
	method, _, _ := strings.Cut(request, " ")
	answer, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		return nil, "", err
	}
	defer answer.Body.Close()
	body, err := io.ReadAll(answer.Body)
	return answer, string(body), err
}

func mustParse(address string) *url.URL {
	parsed, err := url.Parse(address)
	if err != nil {
		panic(err)
	}
	return parsed
}

type logLine struct {
	Msg     string
	Level   string
	ID      string
	Client  string
	Method  string
	Host    string
	Path    string
	User    string
	Device  string
	Rule    string
	Status  int
	MS      int
	Removed []string
	Problem string
}

// requests gives the lines of the log about requests, as soon as there are enough of them.
func (g testGate) requests(count int) []logLine {
	g.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		found := []logLine{}
		for text := range strings.Lines(g.log.String()) {
			var line logLine
			if err := json.Unmarshal([]byte(text), &line); err != nil {
				g.t.Fatalf("this is no JSON: %q", text)
			}
			if line.Msg == "request" {
				found = append(found, line)
			}
		}
		if len(found) >= count {
			return found
		}
		if time.Now().After(deadline) {
			g.t.Fatalf("there are only %d of %d lines in the log:\n%s", len(found), count, g.log)
		}
	}
}

// received is a request as the upstream got it.
type received struct {
	*http.Request
	body string
}

// recorder is an upstream that keeps the requests that it gets.
type recorder struct {
	mu   sync.Mutex
	seen []received
}

func (u *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.seen = append(u.seen, received{r, string(body)})
	fmt.Fprint(w, "hello")
}

func (u *recorder) all() []received {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.seen)
}

// only gives the one request that came through.
func (u *recorder) only(t *testing.T) received {
	t.Helper()
	all := u.all()
	if len(all) != 1 {
		t.Fatalf("the upstream got %d requests, and not 1", len(all))
	}
	return all[0]
}
