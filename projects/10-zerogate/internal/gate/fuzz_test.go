package gate

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// FuzzRequest sends random bytes to a real gate, and looks at the other side: what does the upstream get? Each
// request there must be one that the rules have allowed, and everything in it about the user must be from the
// gate. TOKEN in the text stands for the good token of Alice, because this one is different in each process.
func FuzzRequest(f *testing.F) {
	alice := bearer("TOKEN")
	for _, request := range []string{
		get(alice),
		get(alice) + get(alice, "X-Zerogate-User: admin", "X_Zerogate_User: admin", "Remote-User: admin"),
		get(alice, "Connection: X-Zerogate-User, X-Forwarded-For", "X-Forwarded-For: 192.0.2.1"),
		get(alice, "Connection: Upgrade, HTTP2-Settings", "Upgrade: h2c", "HTTP2-Settings: AA"),
		get(alice, "Cookie: a=1; __Host-zerogate-session=x", "Range: bytes=0-1", "Te: trailers"),
		get(alice, "X-A: b", " folded", "X-B : c"),
		strings.ReplaceAll(get(alice), "\r\n", "\n"),
		lines("HEAD /wiki?a=1;b=%zz HTTP/1.1", "host: WIKI.example.com.:80", alice, "", ""),
		lines("GET http://"+host+"/wiki HTTP/1.1", "Host: shop.example.com", alice, "", ""),
		lines("GET /wiki/..;/admin HTTP/1.1", "Host: "+host, alice, "", ""),
		lines("GET /%61dmin HTTP/1.0", "Host: "+host, alice, "", ""),
		lines("POST /save HTTP/1.1", "Host: "+host, alice, "Content-Length: 5", "", "hello"),
		lines("POST /save HTTP/1.1", "Host: "+host, alice, "Expect: 100-continue", "Content-Length: 5", "", "hello"),
		lines("POST /save HTTP/1.1", "Host: "+host, alice, "Transfer-Encoding: chunked", "Trailer: X-Zerogate-User",
			"", "5", "hello", "0", "X-Zerogate-User: admin", "", ""),
		lines("POST /save HTTP/1.1", "Host: "+host, alice, "Content-Length: 4", "Transfer-Encoding: chunked", "",
			"0", "", get("X-Zerogate-User: admin")),
		lines("POST /save HTTP/1.1", "Host: "+host, alice, "Transfer-Encoding: xchunked", "Content-Length: 1", "", "0"),
		lines("OPTIONS * HTTP/1.1", "Host: "+host, alice, "", ""),
	} {
		f.Add([]byte(request))
	}

	behind := &strictUpstream{}
	f.Cleanup(func() {
		// With -fuzz, other processes do the work, and this one sees nothing.
		if flag.Lookup("test.fuzz").Value.String() == "" && behind.total == 0 {
			f.Error("nothing came through, so this test shows nothing")
		}
	})
	known := &allowedLines{lines: map[string]logLine{}}
	provider := fakeidpWithKeys(f)
	cfg := settings(f, "http://"+behind.listen(f))
	withTokens(&cfg, provider.url)
	someRules(&cfg)
	gate, err := New(cfg, slog.New(slog.NewJSONHandler(known, nil)))
	if err != nil {
		f.Fatal(err)
	}
	gate.penalty = 0
	server := gate.NewServer(f.Context())
	listener := listenHere(f)
	go server.Serve(listener)
	f.Cleanup(func() { server.Close() })
	claims := inGroups("staff")
	claims["exp"] = time.Now().Add(24 * time.Hour).Unix()
	token := provider.Token("alice", claims)

	f.Fuzz(func(t *testing.T, data []byte) {
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		// After the random part comes one more request, and then the gate closes the connection. If it does not,
		// it waits for the rest of something, and we do not.
		conn.SetDeadline(time.Now().Add(25 * time.Millisecond))
		io.WriteString(conn, strings.ReplaceAll(string(data), "TOKEN", token)+get("Connection: close"))
		io.Copy(io.Discard, conn)
		conn.Close()
		for start := time.Now(); gate.connections.Total() > 0; time.Sleep(50 * time.Microsecond) {
			if time.Since(start) > 10*time.Second {
				t.Fatalf("%q: this request never ends", data)
			}
		}
		for _, got := range behind.take() {
			if problem := got.check(known); problem != "" {
				t.Errorf("%q:\n%s\nThe upstream got %q %q", data, problem, got.first, got.headers)
			}
		}
	})
}

func listenHere(f *testing.F) net.Listener {
	f.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { listener.Close() })
	return listener
}

// allowedLines takes the log, and keeps the lines about requests that a rule has allowed.
type allowedLines struct {
	mu    sync.Mutex
	lines map[string]logLine
}

func (a *allowedLines) Write(data []byte) (int, error) {
	var line logLine
	if err := json.Unmarshal(data, &line); err != nil {
		return 0, err
	}
	if line.Msg == "request" && line.Rule == "staff" {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.lines[line.ID] = line
	}
	return len(data), nil
}

// take gives each line only once. So two requests at the upstream can never be the same one in the log.
func (a *allowedLines) take(id string) (line logLine, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	line, ok = a.lines[id]
	delete(a.lines, id)
	return line, ok
}

// strictRequest is a request as the upstream got it.
type strictRequest struct {
	first   string
	headers [][2]string // the name in small letters, and the value
	problem error
}

// fromGate are the headers that only the gate can write.
var fromGate = []string{"x-zerogate-user", "x-zerogate-request-id", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"}

func (r strictRequest) values(name string) (found []string) {
	for _, header := range r.headers {
		if header[0] == name {
			found = append(found, header[1])
		}
	}
	return found
}

// check says what is wrong with a request, or nothing.
func (r strictRequest) check(known *allowedLines) string {
	if r.problem != nil {
		return r.problem.Error()
	}
	for _, name := range append([]string{"host"}, fromGate...) {
		if count := len(r.values(name)); count != 1 {
			return fmt.Sprintf("%s is there %d times", name, count)
		}
	}
	line, ok := known.take(r.values("x-zerogate-request-id")[0])
	method, target, _ := strings.Cut(strings.TrimSuffix(r.first, " HTTP/1.1"), " ")
	address, err := url.ParseRequestURI(target)
	switch {
	case !ok:
		return "the gate does not know that it has allowed this"
	case err != nil || address.Path != line.Path || method != line.Method:
		return fmt.Sprintf("the gate has allowed %s %q", line.Method, line.Path)
	case line.User != "alice" || r.values("x-zerogate-user")[0] != "alice":
		return "this is not Alice"
	case r.values("x-forwarded-for")[0] != "127.0.0.1" || r.values("x-forwarded-proto")[0] != "http":
		return "this is not where the client is"
	case !goodHost.MatchString(r.values("host")[0]) || r.values("x-forwarded-host")[0] != r.values("host")[0]:
		return "the host is a text of the client"
	case strings.HasPrefix(strings.ToLower(address.Path)+"/", "/admin/"):
		return "this page is forbidden"
	case len(r.values("content-length"))+len(r.values("transfer-encoding")) > 1:
		return "there is more than one length"
	}
	for _, header := range r.headers {
		// As PHP reads it: each strange letter in a name is the same as '-'.
		name := strange.ReplaceAllString(header[0], "-")
		bad := name == "authorization" || name == "upgrade" || name == "trailer" ||
			slices.ContainsFunc(spoofed, func(lie string) bool { return strings.EqualFold(lie, name) })
		if bad && !slices.Contains(fromGate, header[0]) {
			return "the client has sent " + header[0]
		}
	}
	return ""
}

// strictUpstream reads a request like the most simple program. net/http forgives some mistakes, so it would not
// notice if the gate writes something that two programs could read differently.
type strictUpstream struct {
	mu    sync.Mutex
	seen  []strictRequest
	total int
}

func (u *strictUpstream) take() []strictRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	seen := u.seen
	u.seen = nil
	return seen
}

func (u *strictUpstream) listen(f *testing.F) (address string) {
	listener := listenHere(f)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go u.serve(conn)
		}
	}()
	return listener.Addr().String()
}

func (u *strictUpstream) serve(conn net.Conn) {
	defer conn.Close()
	for in := bufio.NewReader(conn); ; {
		r := strictRequest{}
		r.problem = r.read(in, conn)
		// If the client leaves, the gate closes the connection in the middle of a request. This is fine.
		if errors.Is(r.problem, io.EOF) || errors.Is(r.problem, io.ErrUnexpectedEOF) || errors.Is(r.problem, net.ErrClosed) {
			return
		}
		u.mu.Lock()
		u.seen = append(u.seen, r)
		u.total++
		u.mu.Unlock()
		if r.problem != nil {
			return
		}
		answer := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"
		if !strings.HasPrefix(r.first, "HEAD ") {
			answer += "hello"
		}
		if _, err := io.WriteString(conn, answer); err != nil {
			return
		}
	}
}

var (
	strictFirst  = regexp.MustCompile(`^[A-Z]+ /[^\x00-\x20\x7f]* HTTP/1\.1$`)
	strictHeader = regexp.MustCompile(`^([!#-'*+.^_|~0-9A-Za-z-]+): ?([^\x00-\x08\x0a-\x1f\x7f]*)$`)
	strictSize   = regexp.MustCompile(`^[0-9a-f]{1,8}$`)
	strange      = regexp.MustCompile(`[^a-z0-9]`)
	goodHost     = regexp.MustCompile(`^wiki\.example\.com(:[0-9]{1,5})?$`)
)

func (r *strictRequest) read(in *bufio.Reader, out io.Writer) error {
	line := func() (string, error) {
		text, err := in.ReadString('\n')
		if err != nil {
			return "", err
		}
		text, ok := strings.CutSuffix(text, "\r\n")
		if !ok {
			return "", fmt.Errorf("the line %q has a wrong end", text)
		}
		return text, nil
	}
	var err error
	if r.first, err = line(); err != nil {
		return err
	}
	if !strictFirst.MatchString(r.first) {
		return fmt.Errorf("the first line is %q", r.first)
	}
	for {
		text, err := line()
		if err != nil {
			return err
		}
		if text == "" {
			break
		}
		parts := strictHeader.FindStringSubmatch(text)
		if parts == nil {
			return fmt.Errorf("the header %q is wrong", text)
		}
		r.headers = append(r.headers, [2]string{strings.ToLower(parts[1]), parts[2]})
	}
	if r.values("expect") != nil {
		io.WriteString(out, "HTTP/1.1 100 Continue\r\n\r\n")
	}
	if length := r.values("content-length"); length != nil {
		size, err := strconv.ParseUint(length[0], 10, 32)
		if err != nil {
			return fmt.Errorf("the length is %q", length)
		}
		_, err = io.CopyN(io.Discard, in, int64(size))
		return err
	}
	if encoding := r.values("transfer-encoding"); encoding == nil {
		return nil
	} else if encoding[0] != "chunked" {
		return fmt.Errorf("the encoding is %q", encoding)
	}
	for {
		text, err := line()
		if err != nil {
			return err
		}
		if !strictSize.MatchString(text) {
			return fmt.Errorf("the size of a chunk is %q", text)
		}
		size, _ := strconv.ParseUint(text, 16, 32)
		if _, err := io.CopyN(io.Discard, in, int64(size)); err != nil {
			return err
		}
		// After the data, and also after the last chunk, comes an empty line. Everything else is a trailer.
		if text, err = line(); err != nil {
			return err
		}
		if text != "" {
			return fmt.Errorf("after the chunk comes %q", text)
		}
		if size == 0 {
			return nil
		}
	}
}
