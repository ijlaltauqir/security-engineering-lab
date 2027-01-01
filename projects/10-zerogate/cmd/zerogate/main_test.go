package main

import (
	"bufio"
	"bytes"
	"context"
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
)

const (
	example      = "../../examples/zerogate.json"
	exampleTests = "../../examples/policy-tests.json"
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
		{[]string{"run", "--config", bad}, "no TLS yet"},
		{[]string{"run", "--config", bad, "--tests", bad}, "usage:"},
		{[]string{"test-policy", "--config", example}, "usage:"},
		{[]string{"test-policy", "--tests", exampleTests}, "usage:"},
		{[]string{"test-policy", "--config", example, "--tests", exampleTests, "more"}, "usage:"},
		{[]string{"test-policy", "--config", bad, "--tests", exampleTests}, "no TLS yet"},
		{[]string{"test-policy", "--config", example, "--tests", bad + ".missing"}, "no such file"},
		{[]string{"test-policy", "--config", example, "--tests", example}, "zerogate.json: json: "},
		{[]string{"test-policy", "--config", open, "--tests", exampleTests}, "there is no login, so there are no rules"},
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
		!strings.Contains(text, "there is no login") || !strings.HasSuffix(text, "zerogate: stopped\n") {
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
		strings.Contains(text, "browser") || !strings.Contains(text, "what none of the 1 rules allows is forbidden") {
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
