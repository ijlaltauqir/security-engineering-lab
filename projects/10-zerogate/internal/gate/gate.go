// Package gate is the reverse proxy: it takes a request, checks it, cleans it, and gives it to
// the program behind the gate, the upstream.
package gate

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/audit"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/certs"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/limit"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/login"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/token"
)

const (
	requestIDHeader = "X-Zerogate-Request-Id"

	grace = 2 * time.Second

	maxAnswerHeaderBytes = 64 << 10
)

// Gate is the handler for all requests.
type Gate struct {
	upstreams    map[string]*upstream // by the public name
	withoutLogin bool
	tokens       *token.Verifier
	login        *login.Login // nil if there is no login for browsers
	policy       policy.Policy
	crossOrigin  http.CrossOriginProtection
	extra        []string // more headers to remove
	limits       config.Limits
	timeouts     config.Timeouts
	forClients   *certs.Watched                 // nil if the clients come with http://
	onlyDevices  bool                           // nobody comes in without a certificate
	forUpstreams *certs.Watched                 // nil if there is nothing special for the upstreams
	transport    atomic.Pointer[http.Transport] // a new one comes with each new certificate for the upstreams
	users        share
	strangers    share
	connections  *limit.Places
	warnings     *limit.Rates
	penalty      time.Duration
	stats        *stats
	log          *slog.Logger // if there is an audit log, each line also goes there
	audit        *audit.Log   // nil if there is none
	auditLines   slog.Handler // writes only into the audit log, and says if this works
}

// New makes a Gate from checked settings. It reads the files with the certificates, and opens the audit log.
// At the end, somebody must call Close.
func New(cfg config.Config, log *slog.Logger) (*Gate, error) {
	gate := &Gate{
		upstreams:    newUpstreams(cfg),
		withoutLogin: cfg.WithoutLogin,
		policy:       cfg.Policy,
		extra:        cfg.RemoveHeaders,
		limits:       cfg.Limits,
		timeouts:     cfg.Timeouts,
		users:        newShare(cfg.RateLimits.User),
		strangers:    newShare(cfg.RateLimits.Stranger),
		connections:  limit.NewPlaces(cfg.Limits.ConnectionsPerAddress, cfg.Limits.Connections),
		warnings:     limit.NewRates(warningsPerMinute, 1),
		penalty:      penalty,
		stats:        newStats(),
		log:          log,
	}
	if cfg.Audit != nil {
		if err := gate.openAudit(*cfg.Audit); err != nil {
			return nil, err
		}
	}
	if err := gate.openCertificates(cfg, gate.log); err != nil {
		gate.closeAudit()
		return nil, err
	}
	gate.transport.Store(gate.newTransport())
	if !cfg.WithoutLogin {
		gate.tokens = token.New(cfg.Tokens, gate.log)
	}
	if cfg.Login != nil {
		gate.login = login.New(*cfg.Login, gate.tokens, cfg.Policy.Groups())
	}
	if err := writeLine(gate.log.Handler(), "start", "settings", cfg.Digest); err != nil {
		gate.closeAudit()
		return nil, fmt.Errorf("the log: %w", err)
	}
	return gate, nil
}

// NewServer puts the Gate into a server with limits. In net/http, most of them are off. Until ctx is
// over, the gate takes care of the keys for the tokens, the certificates and the audit log.
func (g *Gate) NewServer(ctx context.Context) *http.Server {
	if g.tokens != nil {
		go g.tokens.Run(ctx)
	}
	if g.audit != nil {
		go g.careForAudit(ctx)
	}
	go g.watch(ctx)
	header, total := g.timeouts.Header.Duration, g.timeouts.Total.Duration
	server := &http.Server{
		Handler:             g,
		ReadHeaderTimeout:   header,
		MaxHeaderBytes:      g.limits.HeaderBytes,
		MaxHeaderValueCount: g.limits.HeaderCount,
		IdleTimeout:         g.timeouts.Idle.Duration,
		ConnState:           g.countConnection,
		// The context in ServeHTTP is the clock for a request, because only this one can also stop an
		// upstream. But it cannot stop a read or a write that waits for the client. These two can.
		// Reading ends at the same time. Writing has a moment more, to say "this needs too long".
		ReadTimeout:  total,
		WriteTimeout: total + grace,
		ErrorLog:     slog.NewLogLogger(g.log.Handler(), slog.LevelWarn),
	}
	if g.forClients != nil {
		server.TLSConfig = g.clientTLS()
	}
	return server
}

// exchange is one request and its answer. At the end, it becomes one line in the log.
type exchange struct {
	id       string
	started  time.Time
	host     string
	caller   string // for whom it counts, see limits.go
	user     string // from a valid token or session, and never what somebody only says
	device   string // from a valid certificate of the client, if he has shown one
	rule     string // the rule that has decided, if there was one
	status   int
	removed  []string // the headers that the client must not send
	problem  string
	asked    bool // the upstream got the request
	finished bool
	quiet    bool // then there is no line, because there is one about the same a moment ago
}

// fields are for the log: who wants to do what. There is no query and no value of a header, because there
// are often tokens in them.
func (ex *exchange) fields(r *http.Request) []any {
	return []any{"id", ex.id, "client", r.RemoteAddr, "method", r.Method, "host", ex.host, "path", r.URL.Path,
		"user", ex.user, "device", ex.device, "rule", ex.rule}
}

// done is for an answer of our own that is not an error.
func (ex *exchange) done(status int) {
	ex.status, ex.finished = status, true
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ex := &exchange{id: rand.Text(), started: time.Now()}
	// With defer, there is also a line if ReverseProxy stops with a panic. It does this when an
	// answer breaks off, so that net/http closes the connection. Otherwise, the client would
	// believe that he has everything.
	defer g.write(r, ex)

	name, public, ok := splitHost(r.Host)
	ex.host = name
	// First, who is it? Then the request counts for him, also if it is refused for another reason.
	device, deviceErr := g.device(r.TLS)
	ex.device = device
	var who policy.Person
	var userErr error
	if !g.withoutLogin {
		if who, userErr = g.identify(r, name); userErr == nil {
			ex.user = who.User
		}
	}
	caller, limits := g.caller(r, ex)
	ex.caller = caller
	if problem, wait := limits.enter(caller); problem != "" {
		g.refuseTooMany(w, r, ex, problem, wait)
		return
	}
	defer limits.open.Leave(caller)
	service := g.upstreams[name]
	switch {
	case !ok || service == nil:
		refuse(w, ex, http.StatusMisdirectedRequest, "there is no service with this name")
		return
	case r.Method == http.MethodConnect || r.Method == http.MethodTrace:
		// CONNECT asks for a tunnel. The answer to TRACE is the request itself, also with the
		// headers that only the upstream should see.
		refuse(w, ex, http.StatusNotImplemented, "this method is not possible")
		return
	}
	if deviceErr != nil {
		refuseDevice(w, ex, deviceErr)
		return
	}
	site := login.Site{Host: name, Origin: "http://" + public}
	if r.TLS != nil {
		site.Origin = "https://" + public
	}
	if g.login != nil && strings.HasPrefix(r.URL.Path, ownPaths) {
		g.ownPage(w, r, ex, site)
		return
	}
	if !g.withoutLogin {
		if errors.Is(userErr, login.ErrNobody) && login.IsPage(r) {
			if userErr != login.ErrNobody {
				ex.problem = userErr.Error() // he can log in again, but a false cookie is worth a warning
			}
			g.beginLogin(w, r, ex, site)
			return
		}
		if userErr != nil {
			refuseUser(w, ex, userErr)
			return
		}
		decision := g.decide(r, name, device, who)
		ex.rule = decision.Rule
		if !decision.Allowed {
			refuseDecision(w, ex, decision)
			return
		}
	}
	if r.ContentLength > g.limits.BodyBytes {
		refuse(w, ex, http.StatusRequestEntityTooLarge, "the body is too large")
		return
	}
	// From here on, something can happen. So first, it must be written down.
	if err := g.announce(r, ex); err != nil {
		refuseUnwritten(w, ex, err)
		return
	}
	// Only here, after the rules. Who may not use a service does not learn if it works.
	if wait := service.breaker.Try(caller); wait > 0 {
		refuseService(w, ex, wait)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), g.timeouts.Total.Duration)
	defer cancel()
	r = r.Clone(ctx)
	body := &clientBody{ReadCloser: http.MaxBytesReader(w, r.Body, g.limits.BodyBytes)}
	r.Body = body
	// ReverseProxy would allow a change to another protocol, such as WebSocket or h2c. After it, the
	// connection is a tunnel, and nobody checks what goes through. Without this header, it is a
	// normal request, and ReverseProxy does not let the upstream change the protocol.
	r.Header.Del("Upgrade")

	// A ReverseProxy is only a few settings, so each request has its own. This way, these functions
	// see the variables of this request.
	proxy := httputil.ReverseProxy{
		Transport: g.transport.Load(),
		ErrorLog:  slog.NewLogLogger(g.log.With("id", ex.id).Handler(), slog.LevelWarn),
		// Rewrite, and not Director. After Director, ReverseProxy deletes all headers that the
		// client names in "Connection". So he could delete the ones that we have just set.
		Rewrite: func(pr *httputil.ProxyRequest) {
			ex.removed = removeSpoofed(pr.In.Header, pr.Out.Header, g.extra)
			prepare(pr, service.url, public, ex.id)
			if !g.withoutLogin {
				pr.Out.Header.Set(userHeader, ex.user)
				// The token was for us. If the upstream got it, it could come to the gate with it, and
				// be this user at all other services. Some programs also believe the name in "Basic"
				// without a password, if there is a proxy in front of them.
				pr.Out.Header.Del("Authorization")
				login.RemoveCookies(pr.Out.Header)
			}
		},
		ModifyResponse: func(answer *http.Response) error {
			ex.status = answer.StatusCode
			g.learn(service, ex, true)
			answer.Header.Set(requestIDHeader, ex.id)
			// It tells the browser to use another server for this name, and not the gate.
			answer.Header.Del("Alt-Svc")
			if login.RemoveSetCookies(answer.Header) {
				ex.problem = "the upstream wanted to write a cookie of the gate"
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			fail(w, ex, body, err)
			// With the other errors, it was the client.
			if ex.status == http.StatusBadGateway || ex.status == http.StatusGatewayTimeout {
				g.learn(service, ex, false)
			}
		},
	}
	ex.asked = true
	proxy.ServeHTTP(finalAnswer{w}, r)
	ex.finished = true
}

// prepare changes the request for the upstream. The headers of the client are clean already.
func prepare(pr *httputil.ProxyRequest, upstream *url.URL, public, id string) {
	pr.SetURL(upstream)
	pr.SetXForwarded()
	// The upstream needs the public name for its links, and not 127.0.0.1:9001.
	pr.Out.Host = public
	pr.Out.Header.Set("X-Forwarded-Host", public)
	pr.Out.Header.Set(requestIDHeader, id)
	// Trailers are headers that come after the body, so nobody has checked them.
	pr.Out.Trailer = nil
}

// fail answers when there is no answer from the upstream. The client gets the kind of the problem.
// The details are only for the log, because there are addresses of our network in them.
func fail(w http.ResponseWriter, ex *exchange, body *clientBody, err error) {
	ex.problem = err.Error()
	var tooLarge *http.MaxBytesError
	bodyErr := body.problem()

	switch {
	case errors.As(bodyErr, &tooLarge):
		refuse(w, ex, http.StatusRequestEntityTooLarge, "the body is too large")
	case isTimeout(bodyErr):
		refuse(w, ex, http.StatusRequestTimeout, "the body came too slowly")
	case errors.Is(err, context.Canceled):
		// The client has left. This stops the connection. A normal return would be a "200 OK".
		ex.problem = "the client left before the answer"
		panic(http.ErrAbortHandler)
	case bodyErr != nil:
		refuse(w, ex, http.StatusBadRequest, "the body is damaged or not complete")
	case isTimeout(err):
		refuse(w, ex, http.StatusGatewayTimeout, "the service needs too long")
	default:
		refuse(w, ex, http.StatusBadGateway, "the service does not work")
	}
}

func isTimeout(err error) bool {
	var network net.Error
	return errors.As(err, &network) && network.Timeout()
}

// refuse sends an answer of our own.
func refuse(w http.ResponseWriter, ex *exchange, status int, text string) {
	ex.status = status
	if ex.problem == "" {
		ex.problem = text
	}
	w.Header().Set(requestIDHeader, ex.id)
	http.Error(w, fmt.Sprintf("zerogate: %s (request %s)", text, ex.id), status)
}

// write makes the line for the log.
func (g *Gate) write(r *http.Request, ex *exchange) {
	g.count(ex)
	if ex.quiet {
		return
	}
	if !ex.finished && ex.problem == "" {
		ex.problem = "the answer broke off"
	}
	level := slog.LevelInfo
	if ex.problem != "" || len(ex.removed) > 0 {
		level = slog.LevelWarn
	}
	g.log.Log(context.Background(), level, "request", append(ex.fields(r),
		"status", ex.status, "ms", time.Since(ex.started).Milliseconds(),
		"removed", ex.removed, "problem", ex.problem)...)
}

// splitHost takes apart the Host header. It gives the name, to find the route, and the header as the
// upstream may see it. This is written new, so that no text of the client is in it but the number of
// the port. An upstream often makes links of it, also for mails with "set a new password".
func splitHost(header string) (name, public string, ok bool) {
	name, port, err := net.SplitHostPort(header)
	if err != nil { // there is no port
		name = header
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if err != nil {
		return name, name, true
	}
	return name, net.JoinHostPort(name, port), config.ValidPort(port)
}
