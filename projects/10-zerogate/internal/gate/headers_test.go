package gate

import (
	"bufio"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
)

// These names are written by hand, and not taken from the list in the program. Otherwise, a
// mistake in the list would be in the test too.
var spoofed = []string{
	"X-Zerogate-User", "X-Zerogate-Request-Id", "x-zerogate-anything",
	"Remote-User", "Remote-Groups", "X-Remote-User", "X-Remote-Group", "X-Remote-Extra-Scopes",
	"X-Auth-Request-User", "X-Auth-Request-Email", "X-WEBAUTH-USER", "X-authentik-username",
	"X-Pomerium-Jwt-Assertion", "X-Consumer-Username", "X-Credential-Identifier",
	"X-Authenticated-User", "X-Authenticated-Userid", "Cf-Access-Jwt-Assertion",
	"Cf-Access-Authenticated-User-Email", "Tailscale-User-Login", "X-Goog-Iap-Jwt-Assertion",
	"X-Goog-Authenticated-User-Email", "X-Amzn-Oidc-Data", "X-Amzn-Oidc-Identity",
	"X-MS-CLIENT-PRINCIPAL", "X-MS-CLIENT-PRINCIPAL-NAME",
	"X-User", "X-User-Id", "X-User-Name", "X-User-Email", "X-User-Groups", "X-User-Roles",
	"X-Username", "X-Email", "X-Groups", "X-Roles", "X-Auth-User",
	"Client-Cert", "Client-Cert-Chain", "X-Client-Cert", "X-Client-Cert-Dn",
	"X-SSL-Client-Verify", "Ssl-Client-Cert",
	"Forwarded", "X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Groups",
	"X-Forwarded-Client-Cert", "X-Forwarded-Port", "X-Forwarded-Prefix", "X-Forwarded-Uri",
	"X-Real-IP", "X-Client-IP", "Client-IP", "True-Client-IP", "X-Cluster-Client-Ip",
	"X-Originating-IP", "CF-Connecting-IP", "Fastly-Client-IP", "X-Envoy-External-Address",
	"X-Original-URL", "X-Original-Method", "X-Rewrite-URL", "X-Host",
	"X-HTTP-Method", "X-HTTP-Method-Override", "X-Method-Override", "Proxy",
	// Other ways to write the same for PHP, CGI and WSGI.
	"X_Zerogate_User", "X_Forwarded_User", "REMOTE_USER", "X-Forwarded_User", "x.forwarded.user",
	"X~Remote~User", "Content_Length", "Transfer_Encoding",
}

func TestAClientCannotSayWhoHeIs(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, nil)
	headers := []string{}
	for _, name := range spoofed {
		headers = append(headers, name+": admin", name+": admin2")
	}
	// In parts, because there can be only 100 headers in a request.
	for part := range slices.Chunk(headers, 90) {
		if answer, _ := gate.send(get(part...)); answer.StatusCode != 200 {
			t.Fatalf("status %d", answer.StatusCode)
		}
	}
	for _, request := range upstream.all() {
		for name, values := range request.Header {
			if strings.Contains(strings.Join(values, " "), "admin") {
				t.Errorf("the upstream got %s: %q", name, values)
			}
		}
	}
	removed := 0
	for _, line := range gate.requests(len(upstream.all())) {
		removed += len(line.Removed)
		if line.Level != "WARN" {
			t.Errorf("a lie is worth a warning, and not %s", line.Level)
		}
		if !slices.IsSorted(line.Removed) {
			t.Errorf("not in order: %q", line.Removed)
		}
	}
	if removed != len(spoofed) {
		t.Errorf("%d names are in the log, and not %d", removed, len(spoofed))
	}
}

func TestNormalHeadersStay(t *testing.T) {
	want := map[string]string{
		"Accept": "text/html", "Accept-Encoding": "br", "Authorization": "Bearer abc",
		"Cookie": "a=1; b=2", "User-Agent": "test", "Referer": "http://wiki.example.com/",
		"X-Csrf-Token": "t", "X-Requested-With": "XMLHttpRequest", "X-Request-Id": "7",
		"Origin": "http://wiki.example.com", "Traceparent": "00-1-2-01", "X-Api-Key": "k",
		"Az-Zz09": "the ends of the alphabet", "X-Users": "many", "Remote": "control", "X-Hostname": "h", "Proxy-Status": "x",
		"X-Company-User": "kept, because it is not in the settings",
	}
	headers := []string{}
	for name, value := range want {
		headers = append(headers, name+": "+value)
	}
	upstream := &recorder{}
	gate := start(t, upstream, nil)
	gate.send(get(headers...))
	got := upstream.only(t).Header
	for name, value := range want {
		if got.Get(name) != value {
			t.Errorf("%s: %q, and not %q", name, got.Get(name), value)
		}
	}
	if line := gate.requests(1)[0]; line.Removed != nil || line.Level != "INFO" {
		t.Errorf("the log says %+v", line)
	}
}

func TestNoUserAgentIsAddedByUs(t *testing.T) {
	upstream := &recorder{}
	start(t, upstream, nil).send(get())
	got := upstream.only(t).Header
	for _, name := range []string{"User-Agent", "Accept-Encoding", "Connection", "Te"} {
		if values, ok := got[name]; ok {
			t.Errorf("%s: %q", name, values)
		}
	}
}

func TestMoreHeadersFromTheSettings(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, func(cfg *config.Config) {
		cfg.RemoveHeaders = []string{"x-badge", "x-company-"}
	})
	gate.send(get("X-Badge: 1", "X-Company-User: admin", "X-Badges: 3", "X-Real-IP: 192.0.2.1"))
	got := upstream.only(t).Header
	if got.Get("X-Badge") != "" || got.Get("X-Company-User") != "" || got.Get("X-Real-Ip") != "" {
		t.Errorf("the upstream got %v", got)
	}
	if got.Get("X-Badges") != "3" {
		t.Error("X-Badges is another header, and it is gone")
	}
}

func TestTheUpstreamGetsTheTruth(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, nil)
	answer, _ := gate.send(get("X-Forwarded-For: 192.0.2.1", "X-Forwarded-Host: evil.example",
		"X-Forwarded-Proto: https", "X-Zerogate-Request-Id: mine"))
	id := answer.Header.Get("X-Zerogate-Request-Id")
	if len(id) != 26 {
		t.Errorf("the id for the client is %q", id)
	}
	got := upstream.only(t).Header
	for name, want := range map[string]string{
		"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Host": host, "X-Forwarded-Proto": "http",
		"X-Zerogate-Request-Id": id,
	} {
		if values := got[name]; len(values) != 1 || values[0] != want {
			t.Errorf("%s: %q, and not %q", name, values, want)
		}
	}
	if line := gate.requests(1)[0]; line.ID != id {
		t.Errorf("the log says %q, and the client got %q", line.ID, id)
	}
	second, _ := gate.send(get())
	if second.Header.Get("X-Zerogate-Request-Id") == id {
		t.Error("two requests have the same id")
	}
}

// "Connection: X-Zerogate-User" tells a proxy to delete this header. If it obeys after it has set
// its own headers, the upstream does not learn who the user is.
func TestConnectionCannotDeleteOurHeaders(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, nil)
	gate.send(get("Connection: close, X-Zerogate-Request-Id, X-Forwarded-For, X-Forwarded-Host",
		"Connection: X-Forwarded-Proto"))
	got := upstream.only(t).Header
	for _, name := range []string{
		"X-Zerogate-Request-Id", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
	} {
		if got.Get(name) == "" {
			t.Errorf("%s is gone", name)
		}
	}
}

func TestHeadersForOneConnectionStayThere(t *testing.T) {
	upstream := &recorder{}
	answering := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "X-Internal")
		w.Header().Set("X-Internal", "secret")
		w.Header().Set("Keep-Alive", "timeout=999")
		w.Header().Set("Proxy-Authenticate", "Basic")
		w.Header().Set("X-Normal", "1")
		upstream.ServeHTTP(w, r)
	})
	answer, _ := start(t, answering, nil).send(get("Connection: keep-alive, X-Custom", "X-Custom: 1",
		"Keep-Alive: timeout=999", "Proxy-Connection: keep-alive", "Proxy-Authorization: Basic YTpi",
		"Proxy-Authenticate: x", "TE: gzip", "Trailer: X-Later"))
	got := upstream.only(t).Header
	for _, name := range []string{"Connection", "X-Custom", "Keep-Alive", "Proxy-Connection",
		"Proxy-Authorization", "Proxy-Authenticate", "Te", "Trailer"} {
		if values, ok := got[name]; ok {
			t.Errorf("the upstream got %s: %q", name, values)
		}
	}
	for _, name := range []string{"Connection", "X-Internal", "Keep-Alive", "Proxy-Authenticate"} {
		if values, ok := answer.Header[name]; ok {
			t.Errorf("the client got %s: %q", name, values)
		}
	}
	if answer.Header.Get("X-Normal") != "1" {
		t.Error("X-Normal is gone")
	}
}

// A trailer is a header after the body. Some programs put it to the normal ones.
func TestTrailersCannotSayWhoHeIs(t *testing.T) {
	upstream := &recorder{}
	answer, _ := start(t, upstream, nil).send(lines("POST / HTTP/1.1", "Host: "+host,
		"Transfer-Encoding: chunked", "Trailer: X-Zerogate-User", "TE: trailers", "Connection: TE",
		"", "3", "abc", "0", "X-Zerogate-User: admin", "X-Remote-User: admin", "", ""))
	got := upstream.only(t)
	if answer.StatusCode != 200 || got.body != "abc" {
		t.Errorf("status %d, body %q", answer.StatusCode, got.body)
	}
	if len(got.Trailer) != 0 {
		t.Errorf("the upstream got %v", got.Trailer)
	}
}

func TestTheAnswerIsCleaned(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3="evil.example:443"`)
		w.Header()["X-Zerogate-Request-Id"] = []string{"false", "false"}
		w.Header().Set("Location", "http://127.0.0.1:1/internal")
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.WriteHeader(http.StatusFound)
	})
	gate := start(t, upstream, nil)
	answer, _ := gate.send(get())
	// A redirect is for the client. If the gate followed it, an upstream could send it anywhere.
	if answer.StatusCode != http.StatusFound || answer.Header.Get("Location") != "http://127.0.0.1:1/internal" {
		t.Errorf("status %d, headers %v", answer.StatusCode, answer.Header)
	}
	if len(answer.Header["Set-Cookie"]) != 2 {
		t.Errorf("cookies: %q", answer.Header["Set-Cookie"])
	}
	if answer.Header.Get("Alt-Svc") != "" {
		t.Error("Alt-Svc shows a way around the gate")
	}
	id := gate.requests(1)[0].ID
	if got := answer.Header["X-Zerogate-Request-Id"]; len(got) != 1 || got[0] != id {
		t.Errorf("the id is %q, and not %q", got, id)
	}
}

// Some pages send a part of the answer now, and the next one later, such as a chat. The client must get each part
// at once, and not everything at the end.
func TestEachPartOfAnAnswerComesAtOnce(t *testing.T) {
	seen := make(chan bool)
	gate := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		select {
		case <-seen:
		case <-time.After(5 * time.Second):
			t.Error("the client did not get the first part")
		}
		io.WriteString(w, "second")
	}), nil)
	conn := gate.dial()
	io.WriteString(conn, get())
	answer, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, len("first"))
	if _, err := io.ReadFull(answer.Body, first); err != nil || string(first) != "first" {
		t.Errorf("the first part is %q, error %v", first, err)
	}
	close(seen)
	if rest, err := io.ReadAll(answer.Body); err != nil || string(rest) != "second" {
		t.Errorf("the rest is %q, error %v", rest, err)
	}
}
