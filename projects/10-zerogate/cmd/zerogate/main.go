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

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/gate"
)

const (
	exitOK     = 0
	exitFailed = 1 // it could not run, or could not stop properly, or a test is wrong
	exitUsage  = 2 // wrong command or wrong settings, so it did not start

	// After Ctrl+C, open requests have this time to finish. Docker kills after 10 seconds.
	stopTime = 8 * time.Second

	usage = "usage: zerogate run --config FILE\n" +
		"       zerogate test-policy --config FILE --tests FILE"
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
	testing := command == "test-policy"
	if command != "run" && !testing {
		fmt.Fprintln(stderr, usage)
		return exitUsage
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { fmt.Fprintln(stderr, usage) }
	path := flags.String("config", "", "the settings file")
	tests := ""
	if testing {
		flags.StringVar(&tests, "tests", "", "the file with the tests")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return exitUsage
	}
	if *path == "" || flags.NArg() > 0 || (testing && tests == "") {
		flags.Usage()
		return exitUsage
	}
	if testing {
		return testPolicy(*path, tests, stdout, say)
	}
	return runGate(ctx, *path, stdout, say)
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
	server, err := gate.NewServer(ctx, cfg, slog.New(slog.NewJSONHandler(stdout, nil)))
	if err != nil {
		say("%s: %v", path, err)
		return exitUsage
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		say("%v", err)
		return exitFailed
	}
	describe(cfg, listener.Addr(), say)
	return serve(ctx, server, listener, stopTime, say)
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
