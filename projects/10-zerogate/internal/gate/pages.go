package gate

import (
	"errors"
	"io"
	"net/http"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/login"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/token"
)

const (
	// ownPaths belong to the gate if there is a login, and the upstream never sees them.
	ownPaths   = "/.zerogate/"
	logoutPath = ownPaths + "logout"

	// A button, and not only an address. Otherwise, an image on another website could log people out.
	logoutPage = `<!doctype html><meta charset="utf-8"><title>zerogate</title>` +
		`<form method="post"><button>Log out</button></form>` + "\n"
)

// ownPage answers for the paths of the gate itself.
func (g *Gate) ownPage(w http.ResponseWriter, r *http.Request, ex *exchange, site login.Site) {
	w.Header().Set(requestIDHeader, ex.id)
	switch r.Method + " " + r.URL.Path {
	case "GET " + login.CallbackPath:
		var err error
		if ex.user, err = g.login.Finish(w, r, site); err != nil {
			refuseLogin(w, ex, err)
			return
		}
		ex.done(http.StatusFound)
	case "GET " + logoutPath:
		header := w.Header()
		header.Set("Content-Type", "text/html; charset=utf-8")
		header.Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
		io.WriteString(w, logoutPage)
		ex.done(http.StatusOK)
	case "POST " + logoutPath:
		if g.crossOrigin.Check(r) != nil {
			refuseUser(w, ex, errOtherSite)
			return
		}
		who, _ := g.login.Who(r, site.Host) // for the log, and nobody is also fine
		ex.user = who.User
		g.login.Logout(w)
		io.WriteString(w, "zerogate: you are logged out of "+site.Host+"\n")
		ex.done(http.StatusOK)
	default:
		refuse(w, ex, http.StatusNotFound, "this page does not exist")
	}
}

// beginLogin sends a browser without a session to the provider.
func (g *Gate) beginLogin(w http.ResponseWriter, r *http.Request, ex *exchange, site login.Site) {
	w.Header().Set(requestIDHeader, ex.id)
	if err := g.login.Begin(w, site, r.URL); err != nil {
		ex.problem = err.Error()
		refuse(w, ex, http.StatusInternalServerError, "the login does not work")
		return
	}
	ex.done(http.StatusFound)
}

// refuseLogin answers when a login went wrong. It does not start a new one, because the browser would
// then go in circles if, for example, it takes no cookies.
func refuseLogin(w http.ResponseWriter, ex *exchange, err error) {
	ex.problem = err.Error()
	switch {
	case errors.Is(err, token.ErrNoKeys):
		refuse(w, ex, http.StatusServiceUnavailable, "nobody can be checked at the moment")
	case errors.Is(err, login.ErrProvider):
		refuse(w, ex, http.StatusBadGateway, "the identity provider does not work")
	default:
		refuse(w, ex, http.StatusBadRequest, "the login did not work, so open the first page again")
	}
}
