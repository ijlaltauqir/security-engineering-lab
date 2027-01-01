package gate

import (
	"errors"
	"net/http"
	"strings"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/token"
)

// userHeader says to the upstream who it is. Only the gate can write it, see headers.go.
const userHeader = "X-Zerogate-User"

var errNoToken = errors.New("there is no token")

// identify finds out who sends a request, or says why it is nobody.
func (g *Gate) identify(r *http.Request) (user string, err error) {
	headers := r.Header["Authorization"]
	if len(headers) == 0 {
		return "", errNoToken
	}
	// The next program could take the other one.
	if len(headers) > 1 {
		return "", errors.New("there is more than one Authorization header")
	}
	scheme, text, _ := strings.Cut(headers[0], " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", errNoToken
	}
	return g.tokens.Verify(text)
}

// refuseUser answers somebody whom we do not know. The reason is only for the log: who tries false
// tokens should not learn how near he is.
func refuseUser(w http.ResponseWriter, ex *exchange, err error) {
	ex.problem = err.Error()
	switch {
	case errors.Is(err, token.ErrNoKeys):
		refuse(w, ex, http.StatusServiceUnavailable, "nobody can be checked at the moment")
	case errors.Is(err, errNoToken):
		w.Header().Set("WWW-Authenticate", "Bearer")
		refuse(w, ex, http.StatusUnauthorized, "this needs a token")
	default:
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		refuse(w, ex, http.StatusUnauthorized, "the token is not valid")
	}
}
