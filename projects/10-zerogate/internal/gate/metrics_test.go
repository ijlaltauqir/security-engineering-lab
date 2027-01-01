package gate

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
)

// metric gives the value of one line, or "" if there is none.
func (g testGate) metric(name string) string {
	for line := range strings.Lines(g.gate.metrics()) {
		if value, ok := strings.CutPrefix(line, name+" "); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func (g testGate) metricsAre(want map[string]string) {
	g.t.Helper()
	for name, value := range want {
		if got := g.metric(name); got != value {
			g.t.Errorf("%s is %q, and not %q", name, got, value)
		}
	}
	// Without its type, a program does not know what a number means.
	described := ""
	for line := range strings.Lines(g.gate.metrics()) {
		if kind, ok := strings.CutPrefix(line, "# TYPE "); ok {
			described, _, _ = strings.Cut(kind, " ")
		} else if !strings.HasPrefix(line, "# HELP zerogate_") && (described == "" || !strings.HasPrefix(line, described)) {
			g.t.Errorf("there is no type for %s", line)
		}
	}
}

func TestTheGateCounts(t *testing.T) {
	gate, provider, files := startWithAudit(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/new" {
			w.WriteHeader(http.StatusCreated)
		}
	}))
	token := provider.Token("alice-7", inGroups("staff"))
	for _, path := range []string{"/", "/", "/new", "/admin", "/secret-page/.."} {
		gate.send(lines("GET "+path+" HTTP/1.1", "Host: "+host, bearer(token), "", ""))
	}
	for i := range 3 {
		gate.send(lines("GET / HTTP/1.1", fmt.Sprintf("Host: evil-%d.example", i), "", ""))
	}
	gate.requests(8)
	if len(files.lines("start")) != 1 || len(files.lines("keys")) == 0 {
		t.Error("the audit log has not everything that is in the normal log")
	}
	gate.metricsAre(map[string]string{
		`zerogate_requests_total{service="wiki.example.com",status="200"}`:      "2",
		`zerogate_requests_total{service="wiki.example.com",status="201"}`:      "1",
		`zerogate_requests_total{service="wiki.example.com",status="403"}`:      "1",
		`zerogate_requests_total{service="wiki.example.com",status="400"}`:      "1",
		`zerogate_requests_total{service="",status="421"}`:                      "3",
		`zerogate_request_seconds_count{service="wiki.example.com"}`:            "3", // only these were for the upstream
		`zerogate_request_seconds_bucket{service="wiki.example.com",le="+Inf"}`: "3",
		`zerogate_request_seconds_bucket{service="wiki.example.com",le="30"}`:   "3",
		`zerogate_request_seconds_count{service=""}`:                            "",
		`zerogate_open_requests`:                                     "0",
		`zerogate_breaker_open{service="wiki.example.com"}`:          "0",
		`zerogate_audit_lines_total`:                                 fmt.Sprint(3 + 8 + len(files.lines("start")) + len(files.lines("keys"))),
		`zerogate_audit_errors_total`:                                "0",
		`zerogate_certificate_end_timestamp_seconds{side="clients"}`: "",
	})
	// Who can read the metrics does not learn who uses what.
	for _, secret := range []string{"alice", "evil", "secret-page", "127.0.0.1"} {
		if strings.Contains(gate.gate.metrics(), secret) {
			t.Errorf("%q is in the metrics", secret)
		}
	}
	gate.gate.Close()
	gate.gate.log.Info("too late")
	if got := gate.metric("zerogate_audit_errors_total"); got != "1" {
		t.Errorf("%s errors", got)
	}
}

func TestWhatIsOpenNow(t *testing.T) {
	arrived, goOn := make(chan bool), make(chan bool)
	gate := start(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		arrived <- true
		<-goOn
	}), nil)
	for range 2 {
		fmt.Fprint(gate.dial(), get("Connection: close"))
		<-arrived
	}
	gate.metricsAre(map[string]string{"zerogate_open_requests": "2", "zerogate_open_connections": "2",
		`zerogate_requests_total{service="wiki.example.com",status="200"}`: "", "zerogate_audit_lines_total": ""})
	goOn <- true
	goOn <- true
	gate.requests(2)
	for deadline := time.Now().Add(10 * time.Second); gate.metric("zerogate_open_connections") != "0"; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("there are still open connections")
		}
	}
	gate.metricsAre(map[string]string{"zerogate_open_requests": "0",
		`zerogate_requests_total{service="wiki.example.com",status="200"}`: "2"})
}

func TestTheBreakerAndTheCertificatesInTheMetrics(t *testing.T) {
	gate, visit := startWithBreaker(t, &patient{})
	for _, user := range []string{"alice", "bob", "carol"} {
		visit(user, "/slow")
	}
	gate.metricsAre(map[string]string{
		`zerogate_breaker_open{service="wiki.example.com"}`: "1",
		`zerogate_breaker_open{service="help.example.com"}`: "1", // the same program
		`zerogate_breaker_open{service="shop.example.com"}`: "0",
	})

	c := newCompany(t)
	gate = startAt(t, "https://127.0.0.1:1", func(cfg *config.Config) { c.tls(cfg); c.upstreamTLS(cfg) })
	gate.metricsAre(map[string]string{
		`zerogate_certificate_end_timestamp_seconds{side="clients"}`:   fmt.Sprint(gate.gate.forClients.Content().Own.Leaf.NotAfter.Unix()),
		`zerogate_certificate_end_timestamp_seconds{side="upstreams"}`: fmt.Sprint(gate.gate.forUpstreams.Content().Own.Leaf.NotAfter.Unix()),
	})
	// For the upstreams, there can be only a CA, and no certificate of our own.
	gate = startAt(t, "https://127.0.0.1:1", func(cfg *config.Config) {
		c.upstreamTLS(cfg)
		cfg.UpstreamTLS.Certificate, cfg.UpstreamTLS.Key = "", ""
	})
	if text := gate.gate.metrics(); strings.Contains(text, "timestamp_seconds{") {
		t.Errorf("the metrics are %s", text)
	}
}

// In the log, there is only one line about a flood. So it must be in the metrics.
func TestAFloodIsInTheMetrics(t *testing.T) {
	gate, provider := startWithRates(t, &recorder{}, few(5), few(5))
	token := provider.Token("alice", nil)
	for range 25 {
		gate.send(get(bearer(token)))
	}
	gate.metricsAre(map[string]string{
		`zerogate_requests_total{service="wiki.example.com",status="200"}`: "5",
		`zerogate_requests_total{service="wiki.example.com",status="429"}`: "20",
		`zerogate_request_seconds_count{service="wiki.example.com"}`:       "5",
	})
}

func TestTheFormatOfTheMetrics(t *testing.T) {
	s := newStats()
	s.add("b.example", 200, true, 20*time.Millisecond)
	s.add("b.example", 200, true, 10*time.Millisecond) // exactly the limit belongs to the bucket
	s.add("b.example", 502, true, 45*time.Second)
	s.add("b.example", 1000, false, time.Hour)
	s.add("a.example", 403, false, time.Hour)
	var out strings.Builder
	s.write(&out, func(name, kind, help string) { fmt.Fprintf(&out, "%s %s\n", name, kind) })
	want := `zerogate_requests_total counter
zerogate_requests_total{service="a.example",status="403"} 1
zerogate_requests_total{service="b.example",status="200"} 2
zerogate_requests_total{service="b.example",status="502"} 1
zerogate_requests_total{service="b.example",status="1000"} 1
zerogate_request_seconds histogram
zerogate_request_seconds_bucket{service="b.example",le="0.01"} 1
zerogate_request_seconds_bucket{service="b.example",le="0.05"} 2
zerogate_request_seconds_bucket{service="b.example",le="0.1"} 2
zerogate_request_seconds_bucket{service="b.example",le="0.5"} 2
zerogate_request_seconds_bucket{service="b.example",le="1"} 2
zerogate_request_seconds_bucket{service="b.example",le="5"} 2
zerogate_request_seconds_bucket{service="b.example",le="10"} 2
zerogate_request_seconds_bucket{service="b.example",le="30"} 2
zerogate_request_seconds_bucket{service="b.example",le="+Inf"} 3
zerogate_request_seconds_sum{service="b.example"} 45.03
zerogate_request_seconds_count{service="b.example"} 3
`
	if out.String() != want {
		t.Errorf("it is\n%s", &out)
	}
}

func TestTheMetricsHaveTheirOwnServer(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, nil)
	server := gate.gate.NewMetricsServer()
	if server.ReadTimeout <= 0 || server.WriteTimeout <= 0 || server.MaxHeaderBytes <= 0 {
		t.Errorf("there is a limit missing: %+v", server)
	}
	for _, test := range []struct {
		method, path string
		status       int
	}{{"GET", "/metrics", 200}, {"HEAD", "/metrics", 200}, {"POST", "/metrics", 405}, {"GET", "/", 404}, {"GET", "/metrics/x", 404}} {
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, httptest.NewRequest(test.method, test.path, nil))
		if w.Code != test.status {
			t.Errorf("%s %s: status %d", test.method, test.path, w.Code)
		}
		if test.status == 200 && (w.Header().Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" ||
			!strings.HasPrefix(w.Body.String(), "# HELP zerogate_requests_total ")) {
			t.Errorf("%s: %v, %.100s", test.method, w.Header(), w.Body)
		}
	}
	// At the normal port, this is a page of the wiki, as all others.
	if _, body := gate.send(lines("GET /metrics HTTP/1.1", "Host: "+host, "", "")); body != "hello" {
		t.Errorf("the client got %q", body)
	}
}
