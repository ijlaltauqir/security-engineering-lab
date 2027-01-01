package gate

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
)

func TestARequestGoesThrough(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, nil)
	answer, body := gate.send(lines("PUT /a%2Fb/../c?x=1&y=%20 HTTP/1.1", "Host: "+host+":8600",
		"Content-Length: 4", "", "data"))
	if answer.StatusCode != 200 || body != "hello" {
		t.Errorf("status %d, body %q", answer.StatusCode, body)
	}
	got := upstream.only(t)
	// The path is not changed. If the gate made another one of it, both would see different ones.
	if got.Method != "PUT" || got.RequestURI != "/a%2Fb/../c?x=1&y=%20" || got.body != "data" {
		t.Errorf("the upstream got %s %s %q", got.Method, got.RequestURI, got.body)
	}
	if got.Host != host+":8600" {
		t.Errorf("host: %q", got.Host)
	}
	line := gate.requests(1)[0]
	if !strings.HasPrefix(line.Client, "127.0.0.1:") || line.Method != "PUT" || line.Host != host ||
		line.Path != "/a/b/../c" || line.Status != 200 || line.Problem != "" {
		t.Errorf("the log says %+v", line)
	}
}

func TestEveryNameHasItsOwnUpstream(t *testing.T) {
	wiki, shop := &recorder{}, &recorder{}
	shopServer := httptest.NewServer(shop)
	defer shopServer.Close()
	gate := start(t, wiki, func(cfg *config.Config) {
		address := config.URL{URL: mustParse(shopServer.URL)}
		cfg.Routes = append(cfg.Routes, config.Route{Host: "shop.example.com", Upstream: address})
	})
	gate.send(lines("GET /wiki HTTP/1.1", "Host: "+host, "", ""))
	gate.send(lines("GET /shop HTTP/1.1", "Host: shop.example.com", "", ""))
	if wiki.only(t).URL.Path != "/wiki" || shop.only(t).URL.Path != "/shop" {
		t.Error("a request went to the wrong upstream")
	}
}

func TestOnlyKnownNames(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, nil)
	for name, want := range map[string]int{
		"": 421, "127.0.0.1": 421, "localhost:8600": 421, "evil.example": 421,
		"wiki.example.com.evil.example": 421, "evil.wiki.example.com": 421, "wiki.example.com..": 421,
		"wiki.example.com:evil": 421, "wiki.example.com:": 421, "wiki.example.com:0": 421,
		"wiki.example.com:65536": 421, "wiki.example.com:80:80": 421, "wiki.example.com:+80": 421,
		"wiki.example.com:@evil.example": 400, "wiki.example.com/x": 400,
	} {
		answer, _ := gate.send("GET / HTTP/1.1\r\nHost: " + name + "\r\n\r\n")
		if answer.StatusCode != want {
			t.Errorf("%q: status %d, and not %d", name, answer.StatusCode, want)
		}
	}
	// With a whole address in the first line, HTTP ignores the Host header.
	answer, _ := gate.send("GET http://127.0.0.1:22/ HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
	if answer.StatusCode != 421 {
		t.Errorf("status %d", answer.StatusCode)
	}
	answer, _ = gate.send("GET / HTTP/1.1\r\nHost: " + host + "\r\nHost: evil.example\r\n\r\n")
	if answer.StatusCode != 400 {
		t.Errorf("two names: status %d", answer.StatusCode)
	}
	if len(upstream.all()) != 0 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
	if line := gate.requests(1)[0]; line.Status != 421 || line.Level != "WARN" ||
		line.Problem != "there is no service with this name" {
		t.Errorf("the log says %+v", line)
	}
}

// Many programs make links of the Host header, so it must not have a text of the client.
func TestTheHostIsWrittenNew(t *testing.T) {
	for sent, want := range map[string]string{
		"wiki.example.com": "wiki.example.com", "WIKI.Example.com": "wiki.example.com",
		"wiki.example.com.": "wiki.example.com", "WIKI.example.com.:81": "wiki.example.com:81",
		"[wiki.example.com]:81": "wiki.example.com:81",
	} {
		upstream := &recorder{}
		gate := start(t, upstream, nil)
		gate.send("GET / HTTP/1.1\r\nHost: " + sent + "\r\n\r\n")
		got := upstream.only(t)
		if got.Host != want || got.Header.Get("X-Forwarded-Host") != want {
			t.Errorf("%q: the upstream got %q and %q", sent, got.Host, got.Header["X-Forwarded-Host"])
		}
	}
}

func TestMethods(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, nil)
	for _, request := range []string{
		"TRACE / HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		"CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n",
	} {
		if answer, _ := gate.send(request); answer.StatusCode != http.StatusNotImplemented {
			t.Errorf("%q: status %d", request, answer.StatusCode)
		}
	}
	if len(upstream.all()) != 0 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
	if line := gate.requests(1)[0]; line.Problem != "this method is not possible" {
		t.Errorf("the log says %+v", line)
	}
	for _, method := range []string{"HEAD", "DELETE", "PATCH", "OPTIONS", "PROPFIND"} {
		answer, _ := gate.send(method + " / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
		if answer.StatusCode != 200 {
			t.Errorf("%s: status %d", method, answer.StatusCode)
		}
	}
}

// After an upgrade, the connection is a tunnel. With "h2c", an attacker could send any request
// through it, and the gate would not see them.
func TestThereAreNoTunnels(t *testing.T) {
	// The last one is not a protocol. ReverseProxy would make an error of it that looks as if the
	// upstream did not work.
	for _, protocol := range []string{"websocket", "h2c", "h\xa6c"} {
		upstream := &recorder{}
		answer, body := start(t, upstream, nil).send(get("Connection: Upgrade, HTTP2-Settings",
			"Upgrade: "+protocol, "HTTP2-Settings: AAMAAABkAAQAAP__", "Sec-WebSocket-Version: 13"))
		if answer.StatusCode != 200 || body != "hello" {
			t.Errorf("%q: status %d, body %q", protocol, answer.StatusCode, body)
		}
		for _, name := range []string{"Upgrade", "Connection", "Http2-Settings"} {
			if values, ok := upstream.only(t).Header[name]; ok {
				t.Errorf("the upstream got %s: %q", name, values)
			}
		}
	}
}

func TestAnUpstreamCannotOpenATunnel(t *testing.T) {
	for _, header := range []string{"Connection: Upgrade\r\nUpgrade: h2c\r\n", ""} {
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\n"+header+"\r\n")
			io.Copy(io.Discard, conn)
		})
		gate := start(t, upstream, nil)
		for _, headers := range [][]string{nil, {"Connection: Upgrade", "Upgrade: h2c"}} {
			answer, _ := gate.send(get(headers...))
			if answer.StatusCode != http.StatusBadGateway {
				t.Errorf("%q, %q: status %d", header, headers, answer.StatusCode)
			}
		}
		if line := gate.requests(2)[0]; line.Status != 502 || !strings.Contains(line.Problem, "protocol") {
			t.Errorf("the log says %+v", line)
		}
	}
}

// Request smuggling: the first program believes the length, the second one the chunks, and what
// is left over becomes a request that nobody has checked. Here, the gate must see all of them.
func TestNoRequestIsHidden(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, nil)
	gate.send(lines("POST /first HTTP/1.1", "Host: "+host, "Content-Length: 6",
		"Transfer-Encoding: chunked", "", "0", "", "GET /second HTTP/1.1", "Host: "+host, "", ""))
	all := upstream.all()
	log := gate.requests(len(all))
	if len(log) != len(all) {
		t.Fatalf("the upstream got %d requests, and %d are in the log", len(all), len(log))
	}
	for i, got := range all {
		if got.URL.Path != log[i].Path || got.body != "" {
			t.Errorf("the upstream got %s with %q, and the log says %s", got.URL.Path, got.body, log[i].Path)
		}
	}
	for _, header := range []string{
		"Content-Length: 1\r\nContent-Length: 2", "Content-Length: +1", "Transfer-Encoding: xchunked",
		"Transfer-Encoding: chunked, identity", "Transfer-Encoding : chunked", "X-A: a\x00b",
	} {
		answer, _ := gate.send(lines("POST / HTTP/1.1", "Host: "+host, header, "", "0", "", ""))
		if answer.StatusCode != 400 && answer.StatusCode != 501 {
			t.Errorf("%q: status %d", header, answer.StatusCode)
		}
	}
}

func TestTheClientLearnsNothingAboutTheUpstream(t *testing.T) {
	gate := startAt(t, "http://127.0.0.1:1", nil) // nobody listens there
	answer, body := gate.send(get())
	line := gate.requests(1)[0]
	if answer.StatusCode != http.StatusBadGateway || line.Status != http.StatusBadGateway {
		t.Errorf("status %d, and %d in the log", answer.StatusCode, line.Status)
	}
	if want := fmt.Sprintf("zerogate: the service does not work (request %s)\n", line.ID); body != want {
		t.Errorf("got %q, and not %q", body, want)
	}
	if answer.Header.Get("X-Zerogate-Request-Id") != line.ID || line.Level != "WARN" {
		t.Errorf("headers %v, log %+v", answer.Header, line)
	}
	if !strings.Contains(line.Problem, "127.0.0.1:1") {
		t.Errorf("the log does not say what is wrong: %q", line.Problem)
	}
}

func TestTheLogHasNoSecretsAndNoFalseLines(t *testing.T) {
	gate := start(t, &recorder{}, nil)
	gate.send(lines(`GET /a%0a{"msg":"request","status":1}?token=secret1 HTTP/1.1`, "Host: "+host,
		"Cookie: s=secret2", "Authorization: Bearer secret3", "X-Remote-User: secret4", "", ""))
	log := gate.requests(1)
	if len(log) != 1 || log[0].Status != 200 || log[0].Path != "/a\n{\"msg\":\"request\",\"status\":1}" {
		t.Errorf("the log says %+v", log)
	}
	if len(log[0].Removed) != 1 || log[0].Level != "WARN" || !strings.Contains(gate.log.String(), `"ms":`) {
		t.Errorf("the log says %s", gate.log)
	}
	if strings.Contains(gate.log.String(), "secret") {
		t.Errorf("there is a secret in the log: %s", gate.log)
	}
}

// A test cannot see these from the outside, because Go never uses a proxy for 127.0.0.1.
func TestTheWayToTheUpstream(t *testing.T) {
	cfg, err := config.Load("../../examples/zerogate.json")
	if err != nil {
		t.Fatal(err)
	}
	gate, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	transport := gate.transport.Load()
	if transport.Proxy != nil {
		t.Error("requests could go to the proxy that is in the variable HTTP_PROXY")
	}
	if transport.DialContext == nil || transport.IdleConnTimeout != time.Minute {
		t.Error("a connection to an upstream could wait for ever")
	}
}
