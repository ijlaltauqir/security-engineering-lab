package login

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// "__Host-" is a rule for the browser. It only takes such a cookie from exactly this host, and not
// from another one of the same domain. Without it, a hacked shop.example.com could give a visitor of
// wiki.example.com the session of the attacker, and then read what he writes there.
const (
	prefix        = "__Host-zerogate-"
	sessionCookie = prefix + "session"
	attemptCookie = prefix + "login"

	maxCookieBytes = 4096 // a browser throws a larger one away, and says nothing
)

var errNoCookie = errors.New("the browser did not send the cookie")

// jar puts our data into cookies and gets it back. The browser keeps the data, but cannot read or
// change it. So the gate must remember nothing, and a million visitors need no memory.
type jar struct {
	aead cipher.AEAD
}

// newJar makes a new key, which is only in the memory. Nobody can steal it from a disk or a backup, but
// after a restart all cookies are worth nothing, and everybody must log in again.
func newJar() jar {
	key := make([]byte, 32) // AES-256
	rand.Read(key)          // it cannot fail: without random numbers, Go stops the program
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // only possible with a key of another size
	}
	// This one makes a new random nonce for each text. The same nonce two times would break GCM.
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	return jar{aead}
}

// put encrypts the value. The name and the host are not secret, but the value only opens with the same
// ones. So nobody can use a session of the wiki in the shop, or a login that has just begun as a session.
func (j jar) put(w http.ResponseWriter, name, host string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	text := base64.RawURLEncoding.EncodeToString(j.aead.Seal(nil, nil, data, []byte(name+" "+host)))
	// Without this error, the browser would come back without the cookie, and go in circles.
	if size := len(name) + len(text); size > maxCookieBytes {
		return fmt.Errorf("the cookie has %d bytes, and a browser takes only %d", size, maxCookieBytes)
	}
	setCookie(w, name, text, 0)
	return nil
}

// get opens a cookie. If it works, this gate has written the value, for this name and this host.
func (j jar) get(r *http.Request, name, host string, into any) error {
	cookies := r.CookiesNamed(name)
	if len(cookies) == 0 {
		return errNoCookie
	}
	if len(cookies) > 1 {
		return errors.New("the same cookie is there more than once")
	}
	sealed, err := base64.RawURLEncoding.DecodeString(cookies[0].Value)
	if err != nil {
		return errors.New("the cookie is damaged")
	}
	data, err := j.aead.Open(nil, nil, sealed, []byte(name+" "+host))
	if err != nil {
		return errors.New("the cookie is not from us, not for this service, or older than our last start")
	}
	return json.Unmarshal(data, into)
}

// setCookie writes a cookie. With a maxAge below zero, the browser deletes it.
func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, MaxAge: maxAge,
		Path: "/", Secure: true, // the browser wants both for "__Host-"
		HttpOnly: true, // no script can read it
		// Other websites cannot send a form with this cookie. "Strict" would be too much: when somebody
		// comes back from the provider, this also counts as another website, and he would never be in.
		SameSite: http.SameSiteLaxMode,
	})
}

// RemoveSetCookies deletes our cookies from an answer of an upstream, and says if there was one. A hacked upstream
// could log in with its own name, and give this session to everybody who visits it. Then the audit log has the wrong
// name for everything that they do.
func RemoveSetCookies(header http.Header) (found bool) {
	kept := []string{}
	for _, line := range header["Set-Cookie"] {
		// A browser can read "=name=value" as a cookie without a name, and then sends back "name=value".
		if strings.HasPrefix(strings.TrimLeft(line, " \t="), prefix) {
			found = true
			continue
		}
		kept = append(kept, line)
	}
	if found {
		header["Set-Cookie"] = kept
	}
	return found
}

// RemoveCookies deletes our cookies from a request and leaves the others. If a hacked upstream got
// them, it could be this user until the session is over.
func RemoveCookies(header http.Header) {
	kept := []string{}
	for _, line := range header["Cookie"] {
		for part := range strings.SplitSeq(line, ";") {
			// Only these two are allowed around a cookie. TrimSpace would also take away others, and then a
			// damaged name such as "\u00a0admin" would become "admin" here.
			part = strings.Trim(part, " \t")
			if part != "" && !strings.HasPrefix(strings.TrimSpace(part), prefix) {
				kept = append(kept, part)
			}
		}
	}
	header.Del("Cookie")
	if len(kept) > 0 {
		header.Set("Cookie", strings.Join(kept, "; "))
	}
}
