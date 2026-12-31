package gate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
)

func ms(n int) config.Duration {
	return config.Duration{Duration: time.Duration(n) * time.Millisecond}
}

func TestLimitForHeaders(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, func(cfg *config.Config) {
		cfg.Limits.HeaderBytes = 8 << 10
		cfg.Limits.HeaderCount = 20
	})
	many := func(count int) string {
		// With the Host, there is one more.
		return get(slicesOf("X-A: 1", count-1)...)
	}
	for _, test := range []struct {
		name, request string
		want          int
	}{
		{"8 KB", get("X-A: " + strings.Repeat("a", 8<<10-100)), 200},
		// net/http adds 4 KB to the limit.
		{"12 KB", get("X-A: " + strings.Repeat("a", 12<<10)), 431},
		{"a long address", "GET /" + strings.Repeat("a", 12<<10) + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n", 431},
		{"20 headers", many(20), 200},
		{"21 headers", many(21), 431},
	} {
		if answer, _ := gate.send(test.request); answer.StatusCode != test.want {
			t.Errorf("%s: status %d, and not %d", test.name, answer.StatusCode, test.want)
		}
	}
	if got := len(upstream.all()); got != 2 {
		t.Errorf("%d requests came through, and not 2", got)
	}
}

func slicesOf(text string, count int) []string {
	all := make([]string, count)
	for i := range all {
		all[i] = text
	}
	return all
}

func TestLimitForTheBody(t *testing.T) {
	upstream := &recorder{}
	gate := start(t, upstream, func(cfg *config.Config) { cfg.Limits.BodyBytes = 1000 })
	withLength := func(size int) string {
		return lines("POST / HTTP/1.1", "Host: "+host, fmt.Sprintf("Content-Length: %d", size), "",
			strings.Repeat("a", size))
	}
	inChunks := func(size int) string {
		return lines("POST / HTTP/1.1", "Host: "+host, "Transfer-Encoding: chunked", "",
			fmt.Sprintf("%x", size), strings.Repeat("a", size), "0", "", "")
	}
	for i, test := range []struct {
		name, request string
		want          int
	}{
		{"exactly the limit", withLength(1000), 200},
		{"exactly the limit in chunks", inChunks(1000), 200},
		{"one more", withLength(1001), 413},
		{"one more in chunks", inChunks(1001), 413},
	} {
		answer, body := gate.send(test.request)
		if answer.StatusCode != test.want {
			t.Errorf("%s: status %d, and not %d", test.name, answer.StatusCode, test.want)
		}
		if test.want == 413 && !strings.Contains(body, "zerogate: the body is too large (") {
			t.Errorf("%s: %q", test.name, body)
		}
		if line := gate.requests(i + 1)[i]; line.Status != test.want {
			t.Errorf("%s: the log says %+v", test.name, line)
		}
	}
	for _, got := range upstream.all() {
		if len(got.body) > 1000 {
			t.Errorf("the upstream got %d bytes", len(got.body))
		}
	}
}

func TestATooLargeLengthDoesNotReachTheUpstream(t *testing.T) {
	var arrived atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { arrived.Add(1) })
	gate := start(t, upstream, func(cfg *config.Config) { cfg.Limits.BodyBytes = 100_000 })
	answer, _ := gate.send(lines("POST / HTTP/1.1", "Host: "+host, "Content-Length: 100001", "",
		strings.Repeat("a", 100_001)))
	if answer.StatusCode != http.StatusRequestEntityTooLarge || arrived.Load() != 0 {
		t.Errorf("status %d, and %d requests came through", answer.StatusCode, arrived.Load())
	}
	// If the gate had tried to send it, this would be the error of the transport.
	if line := gate.requests(1)[0]; line.Problem != "the body is too large" {
		t.Errorf("the log says %+v", line)
	}
}

func TestADamagedBodyIsNotTheFaultOfTheUpstream(t *testing.T) {
	gate := start(t, &recorder{}, nil)
	answer, body := gate.send(lines("POST / HTTP/1.1", "Host: "+host, "Transfer-Encoding: chunked", "",
		"zz", "abc", "0", "", ""))
	if answer.StatusCode != http.StatusBadRequest || !strings.Contains(body, "the body is damaged or not complete (") {
		t.Errorf("status %d, body %q", answer.StatusCode, body)
	}
}

// Slowloris: many clients that never finish their request need all places of a server.
func TestSlowHeaders(t *testing.T) {
	gate := start(t, &recorder{}, func(cfg *config.Config) { cfg.Timeouts.Header = ms(200) })
	for _, sent := range []string{"", "GET / HTTP/1.1\r\nHost: "} {
		conn := gate.dial()
		io.WriteString(conn, sent)
		began := time.Now()
		if _, err := io.ReadAll(conn); err != nil {
			t.Errorf("%q: %v", sent, err)
		}
		if took := time.Since(began); took < 100*time.Millisecond || took > 2*time.Second {
			t.Errorf("%q: closed after %s", sent, took)
		}
	}
}

func TestIdleConnections(t *testing.T) {
	gate := start(t, &recorder{}, func(cfg *config.Config) { cfg.Timeouts.Idle = ms(200) })
	conn := gate.dial()
	io.WriteString(conn, get())
	began := time.Now()
	if _, err := io.ReadAll(conn); err != nil {
		t.Error(err)
	}
	if took := time.Since(began); took < 100*time.Millisecond || took > 2*time.Second {
		t.Errorf("closed after %s", took)
	}
}

func TestASlowBodyIsTheFaultOfTheClient(t *testing.T) {
	gate := start(t, &recorder{}, func(cfg *config.Config) { cfg.Timeouts.Total = ms(300) })
	began := time.Now()
	answer, body := gate.send(lines("POST / HTTP/1.1", "Host: "+host, "Content-Length: 10", "", "abc"))
	if answer.StatusCode != http.StatusRequestTimeout || !strings.Contains(body, "too slowly (") {
		t.Errorf("status %d, body %q", answer.StatusCode, body)
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("the answer came after %s", took)
	}
	if !answer.Close {
		t.Error("the rest of the body would become the next request, but the connection stays open")
	}
}

// The gate has refused this request already, but net/http still waits for the body.
func TestASlowBodyThatNobodyWants(t *testing.T) {
	gate := start(t, &recorder{}, func(cfg *config.Config) { cfg.Timeouts.Total = ms(300) })
	conn := gate.dial()
	io.WriteString(conn, lines("POST / HTTP/1.1", "Host: evil.example", "Content-Length: 10", "", "abc"))
	began := time.Now()
	if _, err := io.ReadAll(conn); err != nil {
		t.Error(err)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("closed after %s", took)
	}
}

func TestAnUpstreamThatDoesNotAnswer(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	stuck := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-stop })
	for name, change := range map[string]func(*config.Config){
		"answer": func(cfg *config.Config) { cfg.Timeouts.Answer = ms(200) },
		"total":  func(cfg *config.Config) { cfg.Timeouts.Total = ms(200) },
	} {
		gate := start(t, stuck, change)
		began := time.Now()
		answer, body := gate.send(get())
		if answer.StatusCode != http.StatusGatewayTimeout || !strings.Contains(body, "the service needs too long (") {
			t.Errorf("%s: status %d, body %q", name, answer.StatusCode, body)
		}
		if took := time.Since(began); took > 2*time.Second {
			t.Errorf("%s: the answer came after %s", name, took)
		}
	}
}

func TestAnUpstreamThatCrashesDuringTheBody(t *testing.T) {
	crashing := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadFull(r.Body, make([]byte, 1000))
		panic(http.ErrAbortHandler)
	})
	gate := start(t, crashing, nil)
	for i := range 50 { // the reason depends on who is faster, so once is not enough
		conn := gate.dial()
		go fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: 5000000\r\n\r\n%s",
			host, strings.Repeat("a", 5000000))
		if line := gate.requests(i + 1)[i]; line.Status != http.StatusBadGateway {
			t.Fatalf("the log says %+v", line)
		}
	}
}

func TestAnUpstreamThatCrashesAfterTheBody(t *testing.T) {
	crashing := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		panic(http.ErrAbortHandler)
	})
	answer, _ := start(t, crashing, nil).send(lines("POST / HTTP/1.1", "Host: "+host,
		"Content-Length: 5", "", "hello"))
	if answer.StatusCode != http.StatusBadGateway {
		t.Errorf("the client has done nothing wrong, but the status is %d", answer.StatusCode)
	}
}

// The upstream takes the request, but does not read the body. So the gate waits for the upstream,
// and not for the client, although the body is not finished.
func TestAnUpstreamThatDoesNotRead(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	stuck := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-stop })
	gate := start(t, stuck, func(cfg *config.Config) {
		cfg.Timeouts.Total = ms(500)
		cfg.Limits.BodyBytes = 1 << 30
	})
	conn := gate.dial()
	go io.Copy(conn, io.MultiReader(
		strings.NewReader("POST / HTTP/1.1\r\nHost: "+host+"\r\nContent-Length: 104857600\r\n\r\n"),
		bytes.NewReader(make([]byte, 100<<20))))
	if line := gate.requests(1)[0]; line.Status != http.StatusGatewayTimeout {
		t.Errorf("the log says %+v", line)
	}
}

// The client must notice that something is missing. A short answer that looks complete is worse
// than an error.
func TestAnAnswerThatBreaksOff(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	for name, upstream := range map[string]http.HandlerFunc{
		"stops": func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "the first half")
			w.(http.Flusher).Flush()
			<-stop
		},
		"crashes": func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "the first half")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		},
	} {
		gate := start(t, upstream, func(cfg *config.Config) { cfg.Timeouts.Total = ms(300) })
		conn := gate.dial()
		io.WriteString(conn, get())
		began := time.Now()
		answer, body, err := readAnswer(conn, "GET")
		if answer == nil || answer.StatusCode != 200 || body != "the first half" {
			t.Fatalf("%s: %v %q", name, answer, body)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("%s: the client does not notice it: %v", name, err)
		}
		if took := time.Since(began); took > 2*time.Second {
			t.Errorf("%s: this took %s", name, took)
		}
		line := gate.requests(1)[0]
		if line.Problem != "the answer broke off" || line.Level != "WARN" {
			t.Errorf("%s: the log says %+v", name, line)
		}
		// ReverseProxy says why, and the id shows that it is the same request.
		if strings.Count(gate.log.String(), `"id":"`+line.ID+`"`) != 2 {
			t.Errorf("%s: the reason is not in the log: %s", name, gate.log)
		}
	}
}

// A client that asks for much and reads nothing keeps a place too.
func TestAClientThatDoesNotRead(t *testing.T) {
	endless := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for {
			if _, err := w.Write(make([]byte, 1<<20)); err != nil {
				return
			}
		}
	})
	gate := start(t, endless, func(cfg *config.Config) { cfg.Timeouts.Total = ms(300) })
	conn := gate.dial()
	io.WriteString(conn, get())
	line := gate.requests(1)[0]
	if line.Problem != "the answer broke off" || line.MS > 5000 {
		t.Errorf("the log says %+v", line)
	}
}

// All timeouts for the client are over, but he has sent everything. He only waits.
func TestASlowUpstreamIsNotCutTooEarly(t *testing.T) {
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(600 * time.Millisecond)
		io.WriteString(w, "finally")
	})
	gate := start(t, slow, func(cfg *config.Config) {
		cfg.Timeouts.Header, cfg.Timeouts.Idle = ms(200), ms(200)
	})
	if answer, body := gate.send(get()); answer.StatusCode != 200 || body != "finally" {
		t.Errorf("status %d, body %q", answer.StatusCode, body)
	}
}

func TestAClientThatLeaves(t *testing.T) {
	ended := make(chan struct{})
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		close(ended)
	})
	gate := start(t, upstream, nil)
	conn := gate.dial()
	io.WriteString(conn, get())
	time.Sleep(100 * time.Millisecond)
	conn.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the upstream still works for a client that has left")
	}
	line := gate.requests(1)[0]
	if line.Status != 0 || line.Problem != "the client left before the answer" {
		t.Errorf("the log says %+v", line)
	}
}

func TestManyAtTheSameTime(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s", r.URL.Path, body, r.Header.Get("X-Zerogate-Request-Id"))
	})
	gate := start(t, upstream, nil)
	done := make(chan error)
	for i := range 50 {
		go func() {
			answer, err := http.DefaultClient.Do(&http.Request{
				Method: "POST", URL: mustParse(fmt.Sprintf("http://%s/%d", gate.addr, i)), Host: host,
				Body: io.NopCloser(strings.NewReader(fmt.Sprint(i))),
			})
			if err != nil {
				done <- err
				return
			}
			defer answer.Body.Close()
			body, err := io.ReadAll(answer.Body)
			want := fmt.Sprintf("/%d %d %s", i, i, answer.Header.Get("X-Zerogate-Request-Id"))
			if err == nil && string(body) != want {
				err = fmt.Errorf("got %q, and not %q", body, want)
			}
			done <- err
		}()
	}
	for range 50 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

// This client has said that he sends nothing more, but he still listens. A normal end of the
// program would tell him "200 OK", and this is not true.
func TestAClientThatHasHalfLeft(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	stuck := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-stop })
	conn := start(t, stuck, nil).dial()
	io.WriteString(conn, get())
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(conn); len(got) != 0 {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestLimitForTheHeadersOfAnAnswer(t *testing.T) {
	for size, want := range map[int]int{50 << 10: 200, 100 << 10: 502} {
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-A", strings.Repeat("a", size))
		})
		if answer, _ := start(t, upstream, nil).send(get()); answer.StatusCode != want {
			t.Errorf("%d bytes: status %d, and not %d", size, answer.StatusCode, want)
		}
	}
}

// With "Expect: 100-continue", a client asks first, before it sends a large body.
func TestAnUpstreamCanRefuseBeforeTheBody(t *testing.T) {
	refusing := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	answer, _ := start(t, refusing, nil).send(lines("PUT / HTTP/1.1", "Host: "+host,
		"Content-Length: 1000", "Expect: 100-continue", "", ""))
	if answer.StatusCode != http.StatusForbidden {
		t.Errorf("status %d", answer.StatusCode)
	}
}

func TestAnUpstreamThatIsSilentInTheHandshake(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	gate := startAt(t, "https://"+silent.Addr().String(), func(cfg *config.Config) {
		cfg.Timeouts.Connect = ms(200)
	})
	began := time.Now()
	if answer, _ := gate.send(get()); answer.StatusCode != http.StatusGatewayTimeout {
		t.Errorf("status %d", answer.StatusCode)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("the answer came after %s", took)
	}
}

func TestTheCertificateOfAnUpstreamIsChecked(t *testing.T) {
	upstream := &recorder{}
	behind := httptest.NewTLSServer(upstream) // nobody trusts its certificate
	defer behind.Close()
	behind.Config.ErrorLog = log.New(io.Discard, "", 0)
	answer, _ := startAt(t, behind.URL, nil).send(get())
	if answer.StatusCode != http.StatusBadGateway || len(upstream.all()) != 0 {
		t.Errorf("status %d, and %d requests came through", answer.StatusCode, len(upstream.all()))
	}
}
