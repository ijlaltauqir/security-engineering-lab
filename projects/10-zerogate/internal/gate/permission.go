package gate

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

// decide asks the rules about one request. This happens for each request, and not only at the login.
func (g *Gate) decide(r *http.Request, host, device string, who policy.Person) policy.Decision {
	// The address of the connection. In X-Forwarded-For, everybody can write what he wants. If this cannot
	// be read, the address is empty, and then the answer is no.
	from, _ := netip.ParseAddrPort(r.RemoteAddr)
	return g.policy.Decide(policy.Request{
		Person: who, Host: host, Method: r.Method, URL: r.URL, From: from.Addr(), At: time.Now(),
		Device: device,
	})
}

// refuseDecision answers somebody whom we know, but who may not do this. He does not learn which rule it
// was, because it would tell him what to change.
func refuseDecision(w http.ResponseWriter, ex *exchange, decision policy.Decision) {
	ex.problem = decision.Reason
	if decision.Unclear {
		refuse(w, ex, http.StatusBadRequest, "the path or the method is not clear")
		return
	}
	refuse(w, ex, http.StatusForbidden, "you may not do this")
}
