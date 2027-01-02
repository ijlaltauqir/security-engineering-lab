package gate

import (
	"net/http"
	"slices"
	"strings"
)

// spoofable are the headers in which many programs look for the user, his address or the real
// request, because normally only a proxy sets them. If a client sends one, it is a lie.
// A name with a '-' at the end stands for all names that begin like this.
var spoofable = []string{
	// Ours.
	"x-zerogate-",

	// Who somebody is.
	"remote-",                    // Authelia
	"x-remote-",                  // Kubernetes
	"x-auth-request-",            // oauth2-proxy
	"x-webauth-",                 // Grafana
	"x-authentik-",               // authentik
	"x-pomerium-",                // Pomerium
	"x-consumer-",                // Kong
	"x-credential-",              // Kong
	"x-authenticated-",           // Kong
	"cf-access-",                 // Cloudflare Access
	"tailscale-",                 // Tailscale Serve
	"x-goog-iap-",                // Google Identity-Aware Proxy
	"x-goog-authenticated-user-", // Google Identity-Aware Proxy
	"x-amzn-oidc-",               // AWS load balancer
	"x-ms-client-principal",      // Azure
	"x-ms-client-principal-",     // Azure
	"x-user", "x-user-id", "x-user-name", "x-user-email", "x-user-groups", "x-user-roles",
	"x-username", "x-email", "x-groups", "x-roles", "x-auth-user",

	// His certificate.
	"client-cert", "client-cert-chain", // RFC 9440
	"x-client-cert", "x-client-cert-", "x-ssl-", "ssl-client-",

	// Where he is.
	"forwarded",    // RFC 7239
	"x-forwarded-", // Some of these also say who he is, such as X-Forwarded-User.
	"x-real-ip", "x-client-ip", "client-ip", "true-client-ip", "x-cluster-client-ip",
	"x-originating-ip", "cf-connecting-ip", "fastly-client-ip", "x-envoy-",

	// What he wants. With one of these, the gate would check one request, and the program
	// behind it would do another one.
	"x-original-", "x-rewrite-url", "x-host",
	"x-http-method", "x-http-method-override", "x-method-override",
	"proxy", // It becomes HTTP_PROXY in a CGI program. This attack is called httpoxy.
}

// removeSpoofed deletes from out what a client must not say, and returns the names. It goes by the
// headers that came in, because ReverseProxy has already deleted some of them from out.
func removeSpoofed(in, out http.Header, extra []string) (removed []string) {
	for name := range in {
		if !isPlain(name) || matches(name, spoofable) || matches(name, extra) {
			delete(out, name)
			removed = append(removed, name)
		}
	}
	slices.Sort(removed)
	return removed
}

// finalAnswer does not give on what an upstream sends before its answer, such as "103 Early Hints". ReverseProxy
// gives on all headers in it, and does not ask ModifyResponse. So nobody has checked them.
type finalAnswer struct{ http.ResponseWriter }

func (f finalAnswer) WriteHeader(status int) {
	if status >= 200 {
		f.ResponseWriter.WriteHeader(status)
	}
}

// Unwrap is for ReverseProxy. It wants to send each part of an answer at once, and looks here for a way to do it.
func (f finalAnswer) Unwrap() http.ResponseWriter { return f.ResponseWriter }

func matches(name string, list []string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(list, func(entry string) bool {
		return name == entry || strings.HasSuffix(entry, "-") && strings.HasPrefix(name, entry)
	})
}

// isPlain is false for a name like X_Zerogate_User. It is allowed in HTTP, but many programs
// (PHP, CGI, WSGI) write all names with '_'. For them, it is the same as X-Zerogate-User.
func isPlain(name string) bool {
	for _, char := range name {
		letter := 'a' <= char && char <= 'z' || 'A' <= char && char <= 'Z'
		digit := '0' <= char && char <= '9'
		if !letter && !digit && char != '-' {
			return false
		}
	}
	return true
}
