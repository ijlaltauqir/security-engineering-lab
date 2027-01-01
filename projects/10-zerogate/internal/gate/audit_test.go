package gate

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/audit"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
)

// auditFiles are the files of an audit log for a test.
type auditFiles struct {
	t                *testing.T
	key, state, path string
}

func newAudit(t *testing.T) auditFiles {
	t.Helper()
	folder := t.TempDir()
	a := auditFiles{t, filepath.Join(folder, "key"), filepath.Join(folder, "state"), filepath.Join(folder, "log")}
	if err := audit.Create(a.key, a.state); err != nil {
		t.Fatal(err)
	}
	return a
}

func (a auditFiles) settings(cfg *config.Config) {
	cfg.Audit = &config.Audit{Log: a.path, State: a.state}
}

// lines gives the lines with this message that are in the log at the moment.
func (a auditFiles) lines(message string) []logLine {
	a.t.Helper()
	data, err := os.ReadFile(a.path)
	if err != nil {
		a.t.Fatal(err)
	}
	found := []logLine{}
	for text := range strings.Lines(string(data)) {
		var line logLine
		if err := json.Unmarshal([]byte(text), &line); err != nil {
			a.t.Fatalf("this is no JSON: %q", text)
		}
		if line.Msg == message {
			found = append(found, line)
		}
	}
	return found
}

func (a auditFiles) verify() {
	a.t.Helper()
	var out strings.Builder
	if _, problems, err := audit.Verify(a.key, a.state, []string{a.path}, &out); problems != 0 || err != nil {
		a.t.Errorf("%d problems, error %v\n%s", problems, err, &out)
	}
}

func startWithAudit(t *testing.T, upstream http.Handler) (testGate, *fakeidp.Provider, auditFiles) {
	t.Helper()
	files := newAudit(t)
	gate, provider := startWithPages(t, upstream, func(cfg *config.Config) {
		someRules(cfg)
		files.settings(cfg)
	})
	return gate, provider, files
}

// When the upstream gets a request, it must already be in the log. Afterwards is too late: maybe this is the
// request that stops the gate.
func TestARequestIsWrittenDownBeforeItGoesOn(t *testing.T) {
	var files auditFiles
	var before []logLine
	gate, provider, files := startWithAudit(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		before = files.lines("allowed")
		if len(files.lines("request")) != 0 {
			t.Error("the last line is there, and the request is not over")
		}
		w.WriteHeader(http.StatusTeapot)
	}))
	gate.send(lines("POST /pay?token=secret HTTP/1.1", "Host: "+host, bearer(provider.Token("alice", inGroups("staff"))),
		"Content-Length: 0", "", ""))
	if len(before) != 1 {
		t.Fatalf("the upstream sees %d lines", len(before))
	}
	after := gate.requests(1)[0]
	line := before[0]
	if line.User != "alice" || line.Method != "POST" || line.Host != host || line.Path != "/pay" || line.Rule != "staff" ||
		line.ID != after.ID || line.Client != after.Client || line.Client == "" || line.Status != 0 {
		t.Errorf("the line is %+v", line)
	}
	gate.gate.Close()
	if last := files.lines("request"); len(last) != 1 || last[0].Status != http.StatusTeapot || last[0].ID != line.ID {
		t.Errorf("the lines at the end are %+v", last)
	}
	// The standard output has the same lines, but not the first one. It cannot promise anything.
	if strings.Contains(gate.log.String(), `"allowed"`) || strings.Contains(gate.log.String(), `"mac"`) {
		t.Errorf("the standard output is %s", gate.log)
	}
	if data, _ := os.ReadFile(files.path); strings.Contains(string(data), "secret") {
		t.Errorf("there is a secret in the log: %s", data)
	}
	files.verify()
}

func TestWhatIsRefusedIsNotAllowed(t *testing.T) {
	upstream := &recorder{}
	gate, provider, files := startWithAudit(t, upstream)
	staff := bearer(provider.Token("alice", inGroups("staff")))
	for i, test := range []struct {
		request string
		status  int
	}{
		{get(), 401},
		{get(bearer("false")), 401},
		{get("Accept: text/html"), 302},
		{get(bearer(provider.Token("bob", nil))), 403},
		{lines("GET /admin HTTP/1.1", "Host: "+host, staff, "", ""), 403},
		{lines("GET /a/../admin HTTP/1.1", "Host: "+host, staff, "", ""), 400},
		{lines("GET / HTTP/1.1", "Host: evil.example", staff, "", ""), 421},
		{lines("POST / HTTP/1.1", "Host: "+host, staff, "Content-Length: 99999999", "", ""), 413},
		{lines("GET /.zerogate/logout HTTP/1.1", "Host: "+host, "", ""), 200},
	} {
		if answer, _ := gate.send(test.request); answer.StatusCode != test.status {
			t.Errorf("%.60q: status %d, and not %d", test.request, answer.StatusCode, test.status)
		}
		gate.requests(i + 1)
	}
	gate.gate.Close()
	if allowed := files.lines("allowed"); len(allowed) != 0 || len(upstream.all()) != 0 {
		t.Errorf("%d requests came through, and these are allowed: %+v", len(upstream.all()), allowed)
	}
	if all := files.lines("request"); len(all) != 9 || all[4].User != "alice" || all[4].Status != 403 || all[4].Rule != "no admin pages" {
		t.Errorf("%d lines: %+v", len(all), all)
	}
	files.verify()
}

// If nobody can write the log, nobody can come in. Otherwise, an attacker would first fill the disk.
func TestWithoutALogNobodyComesIn(t *testing.T) {
	upstream := &recorder{}
	gate, provider, files := startWithAudit(t, upstream)
	token := provider.Token("alice", inGroups("staff"))
	send := func(status int, text string) {
		t.Helper()
		if answer, body := gate.send(get(bearer(token))); answer.StatusCode != status || !strings.HasPrefix(body, text) {
			t.Errorf("status %d, body %q", answer.StatusCode, body)
		}
	}
	send(200, "hello")

	// There is a folder at the place of the log, so there can be no new file.
	if err := os.Rename(files.path, files.path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(files.path, 0o700); err != nil {
		t.Fatal(err)
	}
	gate.gate.audit.Care()
	for range 5 { // more than the breaker needs. But the service has done nothing wrong
		send(503, "zerogate: nobody can come in at the moment (request ")
	}
	if answer, _ := gate.send(get()); answer.StatusCode != 401 {
		t.Errorf("without a token: status %d", answer.StatusCode)
	}
	if len(upstream.all()) != 1 {
		t.Errorf("%d requests came through", len(upstream.all()))
	}
	// The standard output still works. There is the reason, and the client does not get it.
	if line := gate.requests(7)[1]; line.Status != 503 || line.User != "alice" || line.Level != "WARN" ||
		!strings.Contains(line.Problem, "the audit log: ") || !strings.Contains(line.Problem, "is a directory") {
		t.Errorf("the line is %+v", line)
	}

	if err := os.Remove(files.path); err != nil {
		t.Fatal(err)
	}
	gate.gate.audit.Care()
	send(200, "hello")
}

func TestTheGateLooksAfterTheLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		files := newAudit(t)
		cfg := settings(t, "http://127.0.0.1:1")
		files.settings(&cfg)
		log := &safeBuffer{}
		ctx, stop := context.WithCancel(t.Context())
		gate, err := New(cfg, slog.New(slog.NewJSONHandler(log, nil)))
		if err != nil {
			t.Fatal(err)
		}
		gate.NewServer(ctx)
		time.Sleep(3500 * time.Millisecond)
		synctest.Wait()
		if strings.Contains(log.String(), "moved") {
			t.Errorf("nobody has moved the file: %s", log)
		}
		if err := os.Remove(files.path); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if got := files.lines("audit"); len(got) != 1 || got[0].Level != "WARN" || strings.Count(log.String(), "moved or deleted") != 1 {
			t.Errorf("the new file has the lines %+v, and the standard output is %s", got, log)
		}
		stop()
		synctest.Wait()
		if err := gate.Close(); err != nil {
			t.Error(err)
		}
	})
}

func TestTheFirstAndTheLastLine(t *testing.T) {
	files := newAudit(t)
	c := newCompany(t)
	cfg := settings(t, "http://127.0.0.1:1")
	cfg.Digest = "0123abcd"
	files.settings(&cfg)
	c.tls(&cfg)

	// A gate that cannot start does not keep the log for itself, and does not say that it has started.
	cfg.TLS.Certificate = "missing"
	if _, err := New(cfg, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "tls: open missing") {
		t.Errorf("error %v", err)
	}
	c.tls(&cfg)
	for range 2 {
		gate, err := New(cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		if err := gate.Close(); err != nil {
			t.Error(err)
		}
		if err := gate.Close(); err == nil {
			t.Error("the last line cannot be written twice")
		}
	}
	if len(files.lines("start")) != 2 || len(files.lines("stop")) != 2 || len(files.lines("certificates")) != 2 {
		data, _ := os.ReadFile(files.path)
		t.Errorf("the log is\n%s", data)
	}
	if data, _ := os.ReadFile(files.path); strings.Count(string(data), `"msg":"start","settings":"0123abcd"`) != 2 {
		t.Errorf("the log is\n%s", data)
	}
	files.verify()

	if err := os.Remove(files.state); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg, slog.New(slog.DiscardHandler)); err == nil || !strings.HasPrefix(err.Error(), "audit: open ") {
		t.Errorf("error %v", err)
	}
}

// brokenWriter is a standard output that nobody reads any more.
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestAGateWithoutAnyLogDoesNotStart(t *testing.T) {
	gate, err := New(settings(t, "http://127.0.0.1:1"), slog.New(slog.NewJSONHandler(brokenWriter{}, nil)))
	if gate != nil || err == nil || !strings.HasPrefix(err.Error(), "the log: ") {
		t.Errorf("gate %v, error %v", gate, err)
	}
}

// The errors of net/http are in the audit log too, such as a client with a false certificate.
func TestAFalseCertificateIsInTheAuditLog(t *testing.T) {
	files := newAudit(t)
	c := newCompany(t)
	gate := start(t, &recorder{}, func(cfg *config.Config) {
		c.tls(cfg)
		cfg.TLS.RequireClientCertificate = true
		files.settings(cfg)
	})
	if status, _, err := gate.as(c.client()).try(get()); err == nil {
		t.Errorf("status %d without a certificate", status)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		data, err := os.ReadFile(files.path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "TLS handshake error") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the log is\n%s", data)
		}
	}
}
