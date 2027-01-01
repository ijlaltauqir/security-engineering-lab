package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeca"
)

const (
	example      = "../../examples/zerogate.json"
	exampleTests = "../../examples/policy-tests.json"
	exampleTLS   = "../../examples/zerogate-tls.json"
)

func settings(t *testing.T, listen, upstream string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "zerogate.json")
	text := fmt.Sprintf(`{"listen": %q, "without_login": true, "routes": [{"host": "wiki.example.com", "upstream": %q}]}`,
		listen, upstream)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWrongUse(t *testing.T) {
	bad, open := settings(t, "0.0.0.0:0", "http://127.0.0.1:1"), settings(t, "127.0.0.1:0", "http://127.0.0.1:1")
	for _, test := range []struct {
		args []string
		want string
	}{
		{nil, "usage:"},
		{[]string{"start"}, "usage:"},
		{[]string{"run"}, "usage:"},
		{[]string{"run", "--config"}, "usage:"},
		{[]string{"run", "--confg", bad}, "usage:"},
		{[]string{"run", "--config", bad, "more"}, "usage:"},
		{[]string{"run", "--config", bad + ".missing"}, "no such file"},
		{[]string{"run", "--config", bad}, "without tls, only 127.0.0.1"},
		{[]string{"run", "--config", bad, "--tests", bad}, "usage:"},
		{[]string{"test-policy", "--config", example}, "usage:"},
		{[]string{"test-policy", "--tests", exampleTests}, "usage:"},
		{[]string{"test-policy", "--config", example, "--tests", exampleTests, "more"}, "usage:"},
		{[]string{"test-policy", "--config", bad, "--tests", exampleTests}, "without tls, only 127.0.0.1"},
		// There are no demo-certs in this folder.
		{[]string{"run", "--config", exampleTLS}, "zerogate-tls.json: tls: open demo-certs/gate.pem: no such file"},
		{[]string{"test-policy", "--config", example, "--tests", bad + ".missing"}, "no such file"},
		{[]string{"test-policy", "--config", example, "--tests", example}, "zerogate.json: json: "},
		{[]string{"test-policy", "--config", open, "--tests", exampleTests}, "there is no login, so there are no rules"},
		{[]string{"new-log"}, "usage:"},
		{[]string{"new-log", "--key", bad}, "usage:"},
		{[]string{"new-log", "--key", bad, "--state", ""}, "usage:"},
		{[]string{"new-log", "--key", bad + ".key", "--state", bad + ".state", "more"}, "usage:"},
		{[]string{"new-log", "--key", bad, "--state", bad + ".state"}, "file exists"},
		{[]string{"verify-log", "--key", bad, "--state", bad}, "usage:"},
		{[]string{"verify-log", "--key", bad, "--state", bad, "--config", bad, bad}, "usage:"},
		{[]string{"verify-log", "--key", bad, "--state", bad, bad}, "this is not a file from new-log"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), test.args, &stdout, &stderr); code != 2 {
			t.Errorf("%q: exit code %d", test.args, code)
		}
		if !strings.Contains(stderr.String(), test.want) || stdout.Len() != 0 {
			t.Errorf("%q: stderr %q, stdout %q", test.args, &stderr, &stdout)
		}
	}
}

func TestPolicyCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"test-policy", "--config", example, "--tests", exampleTests}, &stdout, &stderr); code != 0 {
		t.Errorf("exit code %d: %s%s", code, &stdout, &stderr)
	}
	if strings.Count(stdout.String(), "\nok ") < 15 || stderr.String() != "zerogate: the rules do what the tests want\n" {
		t.Errorf("stderr %q, stdout %q", &stderr, &stdout)
	}

	// Somebody opens a door in the settings, and CI says so. In CI, there is no password for the provider.
	data, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(data), `"paths": ["/admin"]`, `"paths": ["/admins"]`, 1)
	text = strings.Replace(text, `"login": {`, `"login": {"secret_file": "/not/here",`, 1)
	path := filepath.Join(t.TempDir(), "zerogate.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"test-policy", "--config", path, "--tests", exampleTests}, &stdout, &stderr); code != 1 {
		t.Errorf("exit code %d", code)
	}
	if !strings.Contains(stdout.String(), "WRONG  allow  alice GET wiki.example.com/admin: ") ||
		!strings.Contains(stderr.String(), "zerogate: problems: ") {
		t.Errorf("stderr %q, stdout %q", &stderr, &stdout)
	}
	// But the gate needs it.
	if code := run(t.Context(), []string{"run", "--config", path}, io.Discard, &stderr); code != 2 ||
		!strings.Contains(stderr.String(), "login: secret_file: open /not/here") {
		t.Errorf("exit code %d, stderr %q", code, &stderr)
	}
}

// From the new log until somebody finds the change in it.
func TestTheAuditLog(t *testing.T) {
	t.Chdir(t.TempDir())
	text := `{"listen": "127.0.0.1:0", "without_login": true, "routes": [{"host": "a", "upstream": "http://127.0.0.1:1"}],
		"audit": {"log": "audit.log", "state": "audit.state"}, "metrics": {"listen": "127.0.0.1:0"}}`
	if err := os.WriteFile("zerogate.json", []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	command := func(want int, args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, &stdout, &stderr); code != want {
			t.Errorf("%q: exit code %d, and not %d", args, code, want)
		}
		return stdout.String() + stderr.String()
	}
	verify := []string{"verify-log", "--key", "audit.key", "--state", "audit.state", "audit.log"}
	if said := command(2, "run", "--config", "zerogate.json"); !strings.Contains(said, "zerogate.json: audit: open audit.state: ") {
		t.Errorf("without new-log, it says %q", said)
	}
	if said := command(0, "new-log", "--key", "audit.key", "--state", "audit.state"); !strings.Contains(said, "audit.key is for you") {
		t.Errorf("new-log says %q", said)
	}

	messages, stderr := io.Pipe()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	code := make(chan int, 1)
	go func() {
		code <- run(ctx, []string{"run", "--config", "zerogate.json"}, io.Discard, stderr)
		stderr.Close()
	}()
	said := bufio.NewScanner(messages)
	address, start := map[string]string{}, ""
	for said.Scan() {
		start += said.Text() + "\n"
		for _, name := range []string{"listening on ", "the metrics are at "} {
			if _, found, ok := strings.Cut(said.Text(), name); ok {
				address[name] = found
			}
		}
		if strings.Contains(said.Text(), "there is no login") { // the last message of the start
			break
		}
	}
	go io.Copy(io.Discard, messages)
	if !strings.Contains(start, "zerogate: each request is written into audit.log before it goes on\n") {
		t.Errorf("at the start, it says %q", start)
	}
	request, _ := http.NewRequest("GET", address["listening on "]+"/page", nil)
	request.Host = "a"
	answer, err := http.DefaultClient.Do(request)
	if err != nil || answer.StatusCode != 502 {
		t.Fatalf("error %v, answer %v", err, answer)
	}
	answer.Body.Close()
	answer, err = http.Get(address["the metrics are at "])
	if err != nil {
		t.Fatal(err)
	}
	metrics, _ := io.ReadAll(answer.Body)
	answer.Body.Close()
	if !strings.Contains(string(metrics), "zerogate_requests_total{service=\"a\",status=\"502\"} 1\n") {
		t.Errorf("the metrics are %s", metrics)
	}
	stop()
	if got := <-code; got != 0 {
		t.Errorf("exit code %d", got)
	}
	if answer, err := http.Get(address["the metrics are at "]); err == nil {
		t.Errorf("the gate has stopped, and the metrics still answer: %s", answer.Status)
	}

	// Start, allowed, request, stop.
	if said := command(0, verify...); said != "zerogate: good lines: 4, and nothing is missing\n" {
		t.Errorf("verify-log says %q", said)
	}
	data, err := os.ReadFile("audit.log")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("audit.log", bytes.Replace(data, []byte("/page"), []byte("/help"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if said := command(1, verify...); said != "WRONG  audit.log, line 2: number 2 was changed\nzerogate: good lines: 3, problems: 1\n" {
		t.Errorf("verify-log says %q", said)
	}
}

func TestThePortForTheMetricsIsNotFree(t *testing.T) {
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	path := filepath.Join(t.TempDir(), "zerogate.json")
	text := fmt.Sprintf(`{"listen": "127.0.0.1:0", "without_login": true, "metrics": {"listen": %q},
		"routes": [{"host": "a", "upstream": "http://127.0.0.1:1"}]}`, other.Addr())
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := run(t.Context(), []string{"run", "--config", path}, io.Discard, &stderr); code != 1 ||
		!strings.Contains(stderr.String(), "zerogate: metrics: ") || !strings.Contains(stderr.String(), "address already in use") {
		t.Errorf("exit code %d, stderr %q", code, &stderr)
	}
}

// At the end, the last line could not be written. Then it must not look as if everything was good.
func TestTheLastLineIsLost(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	stop()
	var stderr bytes.Buffer
	stdout := &oneLine{}
	path := settings(t, "127.0.0.1:0", "http://127.0.0.1:1")
	if code := run(ctx, []string{"run", "--config", path}, stdout, &stderr); code != 1 ||
		!strings.HasSuffix(stderr.String(), "zerogate: the log: the disk is full\n") {
		t.Errorf("exit code %d, stderr %q", code, &stderr)
	}
}

// oneLine has place for one line, and then it is full.
type oneLine struct{ full bool }

func (o *oneLine) Write(p []byte) (int, error) {
	if o.full {
		return 0, errors.New("the disk is full")
	}
	o.full = true
	return len(p), nil
}

func TestThePortIsNotFree(t *testing.T) {
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	var stderr bytes.Buffer
	path := settings(t, other.Addr().String(), "http://127.0.0.1:1")
	if code := run(t.Context(), []string{"run", "--config", path}, io.Discard, &stderr); code != 1 {
		t.Errorf("exit code %d", code)
	}
	if !strings.Contains(stderr.String(), "address already in use") {
		t.Errorf("stderr: %q", &stderr)
	}
}

func TestStopWaitsForOpenRequests(t *testing.T) {
	arrived, goOn := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-goOn
		io.WriteString(w, "finished")
	}))
	defer upstream.Close()

	// The messages come through a pipe, because the first one has the port.
	messages, stderr := io.Pipe()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var stdout bytes.Buffer
	code := make(chan int, 1)
	path := settings(t, "127.0.0.1:0", upstream.URL)
	go func() {
		code <- run(ctx, []string{"run", "--config", path}, &stdout, stderr)
		stderr.Close()
	}()
	said := bufio.NewScanner(messages)
	said.Scan()
	_, address, found := strings.Cut(said.Text(), "listening on ")
	if !found {
		t.Fatalf("the first message is %q", said.Text())
	}
	rest := make(chan string, 1)
	go func() {
		text := ""
		for said.Scan() {
			text += said.Text() + "\n"
		}
		rest <- text
	}()

	answers := make(chan string, 1)
	go func() {
		request, _ := http.NewRequest("GET", address, nil)
		request.Host = "wiki.example.com"
		answer, err := http.DefaultClient.Do(request)
		if err != nil {
			answers <- err.Error()
			return
		}
		defer answer.Body.Close()
		body, _ := io.ReadAll(answer.Body)
		answers <- string(body)
	}()
	<-arrived
	stop()
	select {
	case got := <-code:
		t.Fatalf("it stopped with %d, and a request was still open", got)
	case <-time.After(200 * time.Millisecond):
	}
	close(goOn)
	if got := <-answers; got != "finished" {
		t.Errorf("the client got %q", got)
	}
	if got := <-code; got != 0 {
		t.Errorf("exit code %d", got)
	}
	if text := <-rest; !strings.Contains(text, "wiki.example.com goes to "+upstream.URL) ||
		strings.Contains(text, "WARNING") || !strings.Contains(text, "there is no login") || !strings.HasSuffix(text, "zerogate: stopped\n") {
		t.Errorf("the messages are %q", text)
	}
	if !strings.Contains(stdout.String(), `"status":200`) {
		t.Errorf("the log is %q", &stdout)
	}
}

func TestItSaysWhoCanComeIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "zerogate.json")
	text := `{"listen": "127.0.0.1:0", "routes": [{"host": "a", "upstream": "http://127.0.0.1:1"}],
		"tokens": {"issuer": "https://login.example.com", "audience": "us", "keys_url": "http://127.0.0.1:1/"},
		"policy": {"rules": [{"name": "all", "effect": "allow", "users": ["*"], "hosts": ["*"]}]}}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop() // it starts, and stops at once
	var stderr bytes.Buffer
	if code := run(ctx, []string{"run", "--config", path}, io.Discard, &stderr); code != 0 {
		t.Errorf("exit code %d", code)
	}
	if text := stderr.String(); strings.Contains(text, "there is no login") ||
		!strings.Contains(text, "only with a token from https://login.example.com for us") ||
		strings.Contains(text, "browser") || !strings.Contains(text, "what none of the 1 rules allows is forbidden") ||
		!strings.Contains(text, "a user can send 3000 requests in a minute, and all strangers at one address 300\n") {
		t.Errorf("the messages are %q", text)
	}

	text = strings.TrimSuffix(text, "}") + `, "login": {"client_id": "gate", "session": "8h",
		"authorize_url": "https://login.example.com/authorize", "token_url": "https://login.example.com/token"}}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := run(ctx, []string{"run", "--config", path}, io.Discard, &stderr); code != 0 || !strings.Contains(
		stderr.String(), "a browser and a login at https://login.example.com/authorize, good for 8h0m0s") {
		t.Errorf("exit code %d, the messages are %q", code, &stderr)
	}
}

// A gate that needs the certificate of a device must not say that it is only possible.
func TestItSaysWhichDevicesCanComeIn(t *testing.T) {
	for _, test := range []struct {
		tls  *config.TLS
		want string
	}{
		{nil, "listening on http://127.0.0.1:0\nthere is no login: who can open a connection can use these services\n"},
		{&config.TLS{}, "listening on https://127.0.0.1:0\nthere is no login: who can open a connection can use these services\n"},
		{&config.TLS{ClientCA: "ca.pem", RequireClientCertificate: true}, "listening on https://127.0.0.1:0\n" +
			"only from devices with a certificate from ca.pem\nthere is no login: who can open a connection can use these services\n"},
	} {
		said := ""
		describe(config.Config{TLS: test.tls, WithoutLogin: true}, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)},
			func(format string, values ...any) { said += fmt.Sprintf(format, values...) + "\n" })
		if said != test.want {
			t.Errorf("%+v: it says %q", test.tls, said)
		}
	}
}

// The example with TLS, and the certificates that cmd/fakeca makes. There is no provider, so nobody has a token.
func TestTheExampleWithTLS(t *testing.T) {
	data, err := os.ReadFile(exampleTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if err := fakeca.WriteDemo("demo-certs"); err != nil {
		t.Fatal(err)
	}
	before, _, _ := strings.Cut(strings.Replace(string(data), "127.0.0.1:8443", "127.0.0.1:0", 1), `"routes"`)
	writeWith := func(host string) {
		text := before + `"routes": [{"host": "wiki.localhost", "upstream": "https://127.0.0.1:9443"},
			{"host": "` + host + `", "upstream": "http://192.0.2.1"}]}`
		if err := os.WriteFile("zerogate.json", []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The certificate is not for this name, so every browser would refuse it. Better say it now.
	writeWith("other.example.com")
	var stderr bytes.Buffer
	if code := run(t.Context(), []string{"run", "--config", "zerogate.json"}, io.Discard, &stderr); code != 2 ||
		!strings.Contains(stderr.String(), "not other.example.com") {
		t.Errorf("exit code %d, stderr %q", code, &stderr)
	}
	writeWith("wiki.example.com")

	messages, output := io.Pipe()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	code := make(chan int, 1)
	go func() {
		code <- run(ctx, []string{"run", "--config", "zerogate.json"}, io.Discard, output)
		output.Close()
	}()
	said := bufio.NewScanner(messages)
	said.Scan()
	_, address, found := strings.Cut(said.Text(), "listening on https://")
	if !found {
		t.Fatalf("the first message is %q", said.Text())
	}
	rest := make(chan string, 1)
	go func() {
		text := ""
		for said.Scan() {
			text += said.Text() + "\n"
		}
		rest <- text
	}()
	public, err := os.ReadFile("demo-certs/public-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(public)
	for name, want := range map[string]int{"": 401, "laptop-7": 401, "false-laptop-7": 0} {
		client := &tls.Config{RootCAs: roots, ServerName: "wiki.localhost"}
		if name != "" {
			own, err := tls.LoadX509KeyPair("demo-certs/"+name+".pem", "demo-certs/"+name+".key")
			if err != nil {
				t.Fatal(err)
			}
			// Go leaves it at home if the gate does not know its CA. An attacker tries it.
			client.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &own, nil }
		}
		request, _ := http.NewRequest("GET", "https://"+address, nil)
		request.Host = "wiki.localhost"
		got := 0
		transport := &http.Transport{TLSClientConfig: client, DisableKeepAlives: true}
		if answer, err := transport.RoundTrip(request); err == nil {
			got = answer.StatusCode
			answer.Body.Close()
		}
		if got != want {
			t.Errorf("%q: status %d, and not %d", name, got, want)
		}
	}
	stop()
	if got := <-code; got != 0 {
		t.Errorf("exit code %d", got)
	}
	text := <-rest
	for _, want := range []string{
		"wiki.example.com goes to http://192.0.2.1\nzerogate: WARNING: this is not encrypted",
		"a device can show a certificate from demo-certs/device-ca.pem, and some rules want one",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is not in %q", want, text)
		}
	}
	if strings.Count(text, "WARNING") != 1 {
		t.Errorf("there must be one warning: %q", text)
	}
}

func TestStopDoesNotWaitForEver(t *testing.T) {
	arrived, goOn := make(chan struct{}), make(chan struct{})
	defer close(goOn)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-goOn
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	closed := make(chan error, 1)
	go func() {
		_, err := http.Get("http://" + listener.Addr().String())
		closed <- err
	}()
	go func() {
		<-arrived
		stop()
	}()
	said := ""
	code := serve(ctx, server, listener, 100*time.Millisecond, func(format string, values ...any) {
		said += fmt.Sprintf(format, values...)
	})
	if code != 1 || !strings.Contains(said, "some requests were not finished") {
		t.Errorf("exit code %d, message %q", code, said)
	}
	if err := <-closed; err == nil {
		t.Error("the client got an answer that nobody has sent")
	}
}
