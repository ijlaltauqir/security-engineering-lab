package gate

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/certs"
)

// buckets are the limits for the times, in seconds. The text format of Prometheus wants to know how many requests
// needed less than each of them.
var buckets = [...]float64{0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30}

// stats counts requests since the start.
type stats struct {
	mu       sync.Mutex
	requests map[kind]uint64
	times    map[string]*times // by service
}

// kind is what we count together. There is no user in it: this would be a list of who works when. And there is
// nothing that a client can choose freely, because with a new name in each request, he would fill our memory.
type kind struct {
	service string
	status  int
}

type times struct {
	below [len(buckets)]uint64
	count uint64
	sum   float64
}

func newStats() *stats {
	return &stats{requests: map[kind]uint64{}, times: map[string]*times{}}
}

// add counts one request. The time is only interesting if the upstream was asked.
func (s *stats) add(service string, status int, asked bool, needed time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests[kind{service, status}]++
	if !asked {
		return
	}
	t := s.times[service]
	if t == nil {
		t = &times{}
		s.times[service] = t
	}
	t.count++
	t.sum += needed.Seconds()
	for i, limit := range buckets {
		if needed.Seconds() <= limit {
			t.below[i]++
		}
	}
}

// count is called at the end of each request, also if there is no line about it in the log.
func (g *Gate) count(ex *exchange) {
	service := ex.host
	if g.upstreams[service] == nil {
		service = "" // everybody can write what he wants into Host
	}
	g.stats.add(service, ex.status, ex.asked, time.Since(ex.started))
}

// NewMetricsServer is another server, on another port. At the normal one, every client could ask for the metrics.
func (g *Gate) NewMetricsServer() *http.Server {
	pages := http.NewServeMux()
	pages.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		io.WriteString(w, g.metrics())
	})
	return &http.Server{Handler: pages, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
}

// metrics writes everything in the text format of Prometheus. The names of the services are checked in the
// settings, so there is nothing in them that could break a line.
func (g *Gate) metrics() string {
	var out strings.Builder
	title := func(name, kind, help string) {
		fmt.Fprintf(&out, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	}
	g.stats.write(&out, title)

	title("zerogate_open_requests", "gauge", "Requests that wait for the end of their answer.")
	fmt.Fprintf(&out, "zerogate_open_requests %d\n", g.users.open.Total()+g.strangers.open.Total())
	title("zerogate_open_connections", "gauge", "Connections of clients.")
	fmt.Fprintf(&out, "zerogate_open_connections %d\n", g.connections.Total())

	title("zerogate_breaker_open", "gauge", "1 if the service does not answer, and the gate does not ask it any more.")
	for _, service := range slices.Sorted(maps.Keys(g.upstreams)) {
		open := 0
		if g.upstreams[service].breaker.IsOpen() {
			open = 1
		}
		fmt.Fprintf(&out, "zerogate_breaker_open{service=%q} %d\n", service, open)
	}

	title("zerogate_certificate_end_timestamp_seconds", "gauge", "When our certificate is over.")
	for _, side := range []struct {
		name  string
		files *certs.Watched
	}{{"clients", g.forClients}, {"upstreams", g.forUpstreams}} {
		if side.files != nil && side.files.Content().Own != nil {
			end := side.files.Content().Own.Leaf.NotAfter.Unix()
			fmt.Fprintf(&out, "zerogate_certificate_end_timestamp_seconds{side=%q} %d\n", side.name, end)
		}
	}

	if g.audit != nil {
		written, lost := g.audit.Count()
		title("zerogate_audit_lines_total", "counter", "Lines in the audit log, also from before the last start.")
		fmt.Fprintf(&out, "zerogate_audit_lines_total %d\n", written)
		title("zerogate_audit_errors_total", "counter", "Lines that could not be written since the start.")
		fmt.Fprintf(&out, "zerogate_audit_errors_total %d\n", lost)
	}
	return out.String()
}

func (s *stats) write(out io.Writer, title func(name, kind, help string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	title("zerogate_requests_total", "counter", "Requests. Without a service, the name in Host was wrong.")
	byName := func(a, b kind) int {
		return cmp.Or(strings.Compare(a.service, b.service), cmp.Compare(a.status, b.status))
	}
	for _, k := range slices.SortedFunc(maps.Keys(s.requests), byName) {
		fmt.Fprintf(out, "zerogate_requests_total{service=%q,status=\"%d\"} %d\n", k.service, k.status, s.requests[k])
	}

	const name = "zerogate_request_seconds"
	title(name, "histogram", "Time until the end of the answer, if the upstream was asked.")
	for _, service := range slices.Sorted(maps.Keys(s.times)) {
		t := s.times[service]
		for i, limit := range buckets {
			fmt.Fprintf(out, "%s_bucket{service=%q,le=\"%v\"} %d\n", name, service, limit, t.below[i])
		}
		fmt.Fprintf(out, "%s_bucket{service=%q,le=\"+Inf\"} %d\n", name, service, t.count)
		fmt.Fprintf(out, "%s_sum{service=%q} %v\n%s_count{service=%q} %d\n", name, service, t.sum, name, service, t.count)
	}
}
