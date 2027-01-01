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
	exitFailed = 1 // it could not run, or could not stop properly
	exitUsage  = 2 // wrong command or wrong settings, so it did not start

	// After Ctrl+C, open requests have this time to finish. Docker kills after 10 seconds.
	stopTime = 8 * time.Second

	usage = "usage: zerogate run --config FILE"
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
	if len(args) == 0 || args[0] != "run" {
		fmt.Fprintln(stderr, usage)
		return exitUsage
	}
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { fmt.Fprintln(stderr, usage) }
	path := flags.String("config", "", "the settings file")
	if err := flags.Parse(args[1:]); err != nil {
		return exitUsage
	}
	if *path == "" || flags.NArg() > 0 {
		flags.Usage()
		return exitUsage
	}
	cfg, err := config.Load(*path)
	if err != nil {
		say("%v", err)
		return exitUsage
	}

	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		say("%v", err)
		return exitFailed
	}
	// The log goes to stdout and the messages for people to stderr, so both can be used alone.
	server := gate.NewServer(ctx, cfg, slog.New(slog.NewJSONHandler(stdout, nil)))
	say("listening on http://%s", listener.Addr())
	for _, route := range cfg.Routes {
		say("%s goes to %s", route.Host, route.Upstream)
	}
	if cfg.WithoutLogin {
		say("there is no login: everybody on this computer can use these services")
	} else {
		say("only with a token from %s for %s", cfg.Tokens.Issuer, cfg.Tokens.Audience)
		if cfg.Login != nil {
			say("or with a browser and a login at %s, good for %s", cfg.Login.AuthorizeURL, cfg.Login.Session)
		}
	}
	return serve(ctx, server, listener, stopTime, say)
}

// serve works until ctx is over. Then open requests have the time wait to finish.
func serve(
	ctx context.Context, server *http.Server, listener net.Listener, wait time.Duration,
	say func(string, ...any),
) int {
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(listener) }()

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
