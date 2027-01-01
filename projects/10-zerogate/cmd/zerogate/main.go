// Command zerogate is a reverse proxy that stands in front of web programs.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/audit"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/gate"
)

const (
	exitOK     = 0
	exitFailed = 1 // it could not run, or could not stop properly, or a test or the audit log is wrong
	exitUsage  = 2 // wrong command, wrong settings, or a file that it cannot read, so it did not start

	// After Ctrl+C, open requests have this time to finish. Docker kills after 10 seconds.
	stopTime = 8 * time.Second

	usage = "usage: zerogate run --config FILE\n" +
		"       zerogate test-policy --config FILE --tests FILE\n" +
		"       zerogate new-log --key FILE --state FILE\n" +
		"       zerogate verify-log --key FILE --state FILE LOG..."
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// run is main without the process around it, so that tests can call it.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	say := func(format string, values ...any) {
		fmt.Fprintf(stderr, "zerogate: "+format+"\n", values...)
	}
	command := ""
	if len(args) > 0 {
		command = args[0]
	}
	// Each command needs all of its files, and there are no other flags.
	names := map[string][]string{
		"run":         {"config"},
		"test-policy": {"config", "tests"},
		"new-log":     {"key", "state"},
		"verify-log":  {"key", "state"},
	}[command]
	if names == nil {
		fmt.Fprintln(stderr, usage)
		return exitUsage
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { fmt.Fprintln(stderr, usage) }
	files := map[string]*string{}
	for _, name := range names {
		files[name] = flags.String(name, "", "")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return exitUsage
	}
	wrong := (flags.NArg() > 0) != (command == "verify-log")
	for _, path := range files {
		wrong = wrong || *path == ""
	}
	if wrong {
		flags.Usage()
		return exitUsage
	}
	switch command {
	case "test-policy":
		return testPolicy(*files["config"], *files["tests"], stdout, say)
	case "new-log":
		return newLog(*files["key"], *files["state"], say)
	case "verify-log":
		return verifyLog(*files["key"], *files["state"], flags.Args(), stdout, say)
	}
	return runGate(ctx, *files["config"], stdout, say)
}

// newLog makes the secrets for a new audit log.
func newLog(key, state string, say func(string, ...any)) int {
	if err := audit.Create(key, state); err != nil {
		say("%v", err)
		return exitUsage
	}
	say("%s is for the gate", state)
	say("%s is for you. Bring it to another computer, because who has it can write a false log", key)
	return exitOK
}

// verifyLog looks if somebody has changed the audit log.
func verifyLog(key, state string, logs []string, stdout io.Writer, say func(string, ...any)) int {
	good, problems, err := audit.Verify(key, state, logs, stdout)
	switch {
	case err != nil:
		say("%v", err)
		return exitUsage
	case problems > 0:
		say("good lines: %d, problems: %d", good, problems)
		return exitFailed
	}
	say("good lines: %d, and nothing is missing", good)
	return exitOK
}

// testPolicy asks the rules in the settings about the requests in another file. It starts no gate.
func testPolicy(path, tests string, stdout io.Writer, say func(string, ...any)) int {
	cfg, err := config.LoadWithoutSecret(path)
	if err != nil {
		say("%v", err)
		return exitUsage
	}
	if cfg.WithoutLogin {
		say("%s: there is no login, so there are no rules", path)
		return exitUsage
	}
	file, err := os.Open(tests)
	if err != nil {
		say("%v", err)
		return exitUsage
	}
	defer file.Close()
	problems, err := cfg.Policy.Test(cfg.Hosts(), file, stdout)
	if err != nil {
		say("%s: %v", tests, err)
		return exitUsage
	}
	if problems > 0 {
		say("problems: %d", problems)
		return exitFailed
	}
	say("the rules do what the tests want")
	return exitOK
}

// runGate works until ctx is over.
func runGate(ctx context.Context, path string, stdout io.Writer, say func(string, ...any)) int {
	cfg, err := config.Load(path)
	if err != nil {
		say("%v", err)
		return exitUsage
	}

	// The log goes to stdout and the messages for people to stderr, so both can be used alone.
	g, err := gate.New(cfg, slog.New(slog.NewJSONHandler(stdout, nil)))
	if err != nil {
		say("%s: %v", path, err)
		return exitUsage
	}
	code := listen(ctx, cfg, g, say)
	if err := g.Close(); err != nil {
		say("the log: %v", err)
		return exitFailed
	}
	return code
}

// listen opens the ports, and works until ctx is over.
func listen(ctx context.Context, cfg config.Config, g *gate.Gate, say func(string, ...any)) int {
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		say("%v", err)
		return exitFailed
	}
	defer listener.Close()
	if cfg.Metrics != nil {
		forMetrics, err := net.Listen("tcp", cfg.Metrics.Listen)
		if err != nil {
			say("metrics: %v", err)
			return exitFailed
		}
		server := g.NewMetricsServer()
		go server.Serve(forMetrics)
		defer server.Close()
		cfg.Metrics.Listen = forMetrics.Addr().String() // with the real port, if it was 0
	}
	describe(cfg, listener.Addr(), say)
	return serve(ctx, g.NewServer(ctx), listener, stopTime, say)
}

// describe says in some lines what the settings mean.
func describe(cfg config.Config, address net.Addr, say func(string, ...any)) {
	scheme := "http"
	if cfg.TLS != nil {
		scheme = "https"
	}
	say("listening on %s://%s", scheme, address)
	for _, route := range cfg.Routes {
		say("%s goes to %s", route.Host, route.Upstream)
		if !route.Upstream.IsSafe() {
			say("WARNING: this is not encrypted, so who is on the way can read and change everything")
		}
	}
	if cfg.TLS != nil && cfg.TLS.ClientCA != "" {
		if cfg.TLS.RequireClientCertificate {
			say("only from devices with a certificate from %s", cfg.TLS.ClientCA)
		} else {
			say("a device can show a certificate from %s, and some rules want one", cfg.TLS.ClientCA)
		}
	}
	if cfg.Audit != nil {
		say("each request is written into %s before it goes on", cfg.Audit.Log)
	}
	if cfg.Metrics != nil {
		say("the metrics are at http://%s/metrics", cfg.Metrics.Listen)
	}
	if cfg.WithoutLogin {
		say("there is no login: who can open a connection can use these services")
		return
	}
	say("only with a token from %s for %s", cfg.Tokens.Issuer, cfg.Tokens.Audience)
	if cfg.Login != nil {
		say("or with a browser and a login at %s, good for %s", cfg.Login.AuthorizeURL, cfg.Login.Session)
	}
	say("what none of the %d rules allows is forbidden", len(cfg.Policy.Rules))
	say("a user can send %d requests in a minute, and all strangers at one address %d",
		cfg.RateLimits.User.PerMinute, cfg.RateLimits.Stranger.PerMinute)
}

// serve works until ctx is over. Then open requests have the time wait to finish.
func serve(
	ctx context.Context, server *http.Server, listener net.Listener, wait time.Duration,
	say func(string, ...any),
) int {
	failed := make(chan error, 1)
	go func() {
		if server.TLSConfig != nil {
			failed <- server.ServeTLS(listener, "", "") // the certificate comes from TLSConfig
			return
		}
		failed <- server.Serve(listener)
	}()

	select {
	case err := <-failed:
		say("%v", err)
		return exitFailed
	case <-ctx.Done():
	}
	// ctx is over already, so the time for stopping needs a new one.
	stopping, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	if err := server.Shutdown(stopping); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			say("stopped, but some requests were not finished")
		} else {
			say("%v", err)
		}
		server.Close()
		return exitFailed
	}
	say("stopped")
	return exitOK
}
