package gate

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/login"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/token"
)

// userHeader says to the upstream who it is. Only the gate can write it, see headers.go.
const userHeader = "X-Zerogate-User"

var (
	errNoToken   = errors.New("there is no token")
	errOtherSite = errors.New("another website has sent this request")
)

// identify finds out who sends a request, or says why it is nobody. A program sends a token, and a
// browser sends the cookie of its session.
func (g *Gate) identify(r *http.Request, name string) (policy.Person, error) {
	headers := r.Header["Authorization"]
	// The next program could take the other one.
	if len(headers) > 1 {
		return policy.Person{}, errors.New("there is more than one Authorization header")
	}
	if len(headers) == 1 {
		if scheme, text, _ := strings.Cut(headers[0], " "); strings.EqualFold(scheme, "Bearer") {
			// Then only the token counts. With a false one, the cookie is no second chance.
			return g.tokens.Verify(text)
		}
	}
	if g.login == nil {
		return policy.Person{}, errNoToken
	}
	who, err := g.login.Who(r, name)
	if err != nil {
		return policy.Person{}, err
	}
	// The browser adds the cookie alone, also if the page of somebody else sends a form to us. With
	// SameSite, this stops for other websites, but not for other hosts of the same domain, or for
	// another port. So we also ask the browser where the request is from.
	if g.crossOrigin.Check(r) != nil {
		return policy.Person{}, fmt.Errorf("%w with the session of %q", errOtherSite, who.User)
	}
	return who, nil
}

// refuseUser answers somebody whom we do not know. The reason is only for the log: who tries false
// tokens should not learn how near he is.
func refuseUser(w http.ResponseWriter, ex *exchange, err error) {
	ex.problem = err.Error()
	switch {
	case errors.Is(err, token.ErrNoKeys):
		refuse(w, ex, http.StatusServiceUnavailable, "nobody can be checked at the moment")
	case errors.Is(err, errOtherSite):
		refuse(w, ex, http.StatusForbidden, "this request is from another website")
	case errors.Is(err, errNoToken), errors.Is(err, login.ErrNobody):
		w.Header().Set("WWW-Authenticate", "Bearer")
		refuse(w, ex, http.StatusUnauthorized, "this needs a token")
	default:
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		refuse(w, ex, http.StatusUnauthorized, "the token is not valid")
	}
}
