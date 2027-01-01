package gate

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/limit"
)

const (
	// For the lines in the log about one client who sends too much. With a line for each request, he would
	// fill our disk.
	warningsPerMinute = 6

	// Who sends too much waits so long for the answer that says so. In HTTP/1.1, the next request of a
	// connection comes only after the answer. So a flood becomes slow, and we do not check a thousand
	// tokens in a second only to say "no".
	penalty = time.Second
)

// share is what one client can take.
type share struct {
	rates *limit.Rates
	open  *limit.Places
}

func newShare(rate config.Rate) share {
	return share{
		rates: limit.NewRates(rate.PerMinute, rate.Burst),
		// For all together, the number of connections is the limit: each has only one request at a time.
		open: limit.NewPlaces(rate.AtOnce, math.MaxInt),
	}
}

// enter takes a place for one request, and the caller must give it back at the end. If there is a problem, he
// has no place.
func (s share) enter(caller string) (problem string, wait time.Duration) {
	if err := s.open.Enter(caller); err != nil {
		s.open.Leave(caller)
		return err.Error(), time.Second // nobody knows when the others are finished
	}
	if wait := s.rates.Allow(caller); wait > 0 {
		s.open.Leave(caller)
		return "this client sends too many requests", wait
	}
	return "", 0
}

// caller says for whom a request counts, and how much he can take. For a user, this is his name, so he gets
// no more with more computers. For a stranger, there is only the address. Strangers have their own limit:
// when they have used all of it, the users from the same office can still work.
func (g *Gate) caller(r *http.Request, ex *exchange) (string, share) {
	address := "address " + addressOf(r.RemoteAddr)
	switch {
	case ex.user != "":
		return "user " + ex.user, g.users
	case !g.withoutLogin:
		return address, g.strangers
	// Without a login, there are no users. The certificate is the best that we have, and then the address.
	case ex.device != "":
		return "device " + ex.device, g.users
	}
	return address, g.users
}

// addressOf gives the part of an address that one client cannot change. With IPv6, everybody has a whole
// network (/64), so he could take another address for each request.
func addressOf(remote string) string {
	from, err := netip.ParseAddrPort(remote)
	if err != nil {
		return "unknown"
	}
	address := from.Addr().Unmap()
	if address.Is4() {
		return address.String()
	}
	network, _ := address.Prefix(64) // it cannot fail, because this is IPv6
	return network.String()
}

// refuseTooMany answers a client who has used all of his share. He has no place while he waits here.
// Otherwise, his refused requests would keep out the good ones.
func (g *Gate) refuseTooMany(w http.ResponseWriter, r *http.Request, ex *exchange, problem string, wait time.Duration) {
	ex.problem = problem
	ex.quiet = g.warnings.Allow(ex.caller) > 0
	select {
	case <-time.After(g.penalty):
	case <-r.Context().Done(): // he has left
	}
	retryAfter(w, wait)
	refuse(w, ex, http.StatusTooManyRequests, "too many requests, so wait a moment")
}

// retryAfter says when it makes sense to come back. It counts in full seconds, and 0 would mean "now".
func retryAfter(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
}

// countConnection is called by net/http for each connection that begins or ends. Who only opens
// connections, and sends nothing, never comes to ServeHTTP.
func (g *Gate) countConnection(conn net.Conn, state http.ConnState) {
	address := addressOf(conn.RemoteAddr().String())
	switch state {
	case http.StateNew:
		if err := g.connections.Enter(address); err != nil {
			conn.Close() // net/http notices this, and comes back here with StateClosed
			if g.warnings.Allow("connections of "+address) == 0 {
				g.log.Warn("connection", "client", conn.RemoteAddr().String(), "problem", err.Error())
			}
		}
	case http.StateClosed:
		g.connections.Leave(address)
	}
}

// upstream is a program behind the gate.
type upstream struct {
	url     *url.URL
	breaker *limit.Breaker
}

// newUpstreams finds the upstreams by their public names. If two names lead to the same program, they also
// have the same breaker.
func newUpstreams(cfg config.Config) map[string]*upstream {
	byName, byAddress := map[string]*upstream{}, map[string]*upstream{}
	for _, route := range cfg.Routes {
		address := route.Upstream.Scheme + "://" + route.Upstream.Host
		if byAddress[address] == nil {
			breaker := limit.NewBreaker(cfg.Breaker.Clients, cfg.Breaker.Pause.Duration)
			byAddress[address] = &upstream{url: route.Upstream.URL, breaker: breaker}
		}
		byName[route.Host] = byAddress[address]
	}
	return byName
}

// refuseService answers when the breaker is open. The client has done nothing wrong, so this is not a 429.
func refuseService(w http.ResponseWriter, ex *exchange, wait time.Duration) {
	ex.problem = "the breaker is open, because the service does not answer"
	retryAfter(w, wait)
	refuse(w, ex, http.StatusServiceUnavailable, "the service does not answer at the moment")
}

// learn tells the breaker if the upstream has answered. Each answer is good here, also a "500". It shows
// that the program works, and one broken page is no reason to close all others.
func (g *Gate) learn(service *upstream, ex *exchange, answered bool) {
	if !service.breaker.Done(ex.caller, ex.started, answered) {
		return
	}
	if answered {
		g.log.Info("breaker", "upstream", service.url.String(), "open", false)
		return
	}
	g.log.Warn("breaker", "upstream", service.url.String(), "open", true,
		"problem", fmt.Sprintf("several clients got no answer, the last one because: %s", ex.problem))
}
