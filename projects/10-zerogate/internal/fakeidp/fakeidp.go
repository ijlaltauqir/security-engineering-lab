// Package fakeidp is an identity provider for tests. It gives a token to everybody for every name, and
// it has no passwords. Its keys are made new at each start, and are only in the memory.
package fakeidp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Provider is a fake identity provider.
type Provider struct {
	issuer string

	mu      sync.Mutex
	made    int
	keys    []namedKey // the newest one first
	clients []Client
	codes   map[string]grant
}

type namedKey struct {
	id  string
	key *ecdsa.PrivateKey
}

// New makes a provider with one key. The issuer is the name that it writes into its tokens.
func New(issuer string) *Provider {
	p := &Provider{issuer: issuer, codes: map[string]grant{}}
	p.Rotate()
	return p
}

// Rotate makes a new key. The key before stays public, because there are still good tokens with it. The
// one before that is gone, and so a second call is what a provider does with a stolen key.
func (p *Provider) Rotate() (id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.made++
	id = fmt.Sprintf("key-%d", p.made)
	fresh := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	p.keys = append([]namedKey{{id, fresh}}, p.keys[:min(len(p.keys), 1)]...)
	return id
}

// Token makes a token with the newest key. What is in claims replaces the usual values.
func (p *Provider) Token(user string, claims map[string]any) string {
	all := map[string]any{
		"iss": p.issuer, "aud": "zerogate", "sub": user, "exp": time.Now().Add(5 * time.Minute).Unix(),
	}
	for name, value := range claims {
		all[name] = value
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	newest := p.keys[0]
	return Sign(newest.key, map[string]any{"alg": "ES256", "typ": "JWT", "kid": newest.id}, all)
}

func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method + " " + r.URL.Path {
	case "GET /keys":
		p.mu.Lock()
		keys := []any{}
		for _, named := range p.keys {
			keys = append(keys, JWK(named.id, named.key.Public()))
		}
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write(must(json.Marshal(map[string]any{"keys": keys})))
	case "POST /rotate":
		fmt.Fprintln(w, "the new key is", p.Rotate())
	case "GET /authorize", "POST /authorize":
		p.authorize(w, r)
	case "POST /token":
		if r.PostFormValue("grant_type") == "authorization_code" {
			p.redeem(w, r)
			return
		}
		// No real provider has this. It is a short way to a token for tests with curl.
		claims := map[string]any{}
		if audience := r.PostFormValue("audience"); audience != "" {
			claims["aud"] = audience
		}
		if seconds, err := strconv.Atoi(r.PostFormValue("seconds")); err == nil {
			claims["exp"] = time.Now().Unix() + int64(seconds)
		}
		if groups := r.PostForm["groups"]; groups != nil { // also if it is empty: then he is in no group
			claims["groups"] = strings.Fields(groups[0])
		}
		io.WriteString(w, p.Token(r.PostFormValue("user"), claims))
	default:
		http.NotFound(w, r)
	}
}

// Sign makes a token. It signs everything, also nonsense, because the tests need false tokens.
func Sign(key crypto.Signer, header, claims map[string]any) string {
	return SignText(key, string(must(json.Marshal(header))), string(must(json.Marshal(claims))))
}

// SignText is for what is no correct JSON, or has the same name twice.
func SignText(key crypto.Signer, header, claims string) string {
	content := encode([]byte(header)) + "." + encode([]byte(claims))
	return content + "." + encode(signature(key, []byte(content)))
}

func signature(key crypto.Signer, content []byte) []byte {
	hash := sha256.Sum256(content)
	switch key := key.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(key, content)
	case *rsa.PrivateKey:
		return must(rsa.SignPKCS1v15(nil, key, crypto.SHA256, hash[:]))
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
		if err != nil {
			panic(err)
		}
		both := make([]byte, 64) // FillBytes writes zeros in front of a short number
		r.FillBytes(both[:32])
		s.FillBytes(both[32:])
		return both
	}
	panic(fmt.Sprintf("there is no signature for %T", key))
}

// JWK writes a public key as it is in the file with the keys.
func JWK(id string, public crypto.PublicKey) map[string]any {
	switch public := public.(type) {
	case ed25519.PublicKey:
		return map[string]any{"kid": id, "kty": "OKP", "crv": "Ed25519", "x": encode(public)}
	case *rsa.PublicKey:
		exponent := big.NewInt(int64(public.E)).Bytes()
		return map[string]any{"kid": id, "kty": "RSA", "n": encode(public.N.Bytes()), "e": encode(exponent)}
	case *ecdsa.PublicKey:
		point := must(public.Bytes()) // a 4, and then the two numbers
		return map[string]any{"kid": id, "kty": "EC", "crv": "P-256",
			"x": encode(point[1:33]), "y": encode(point[33:])}
	}
	panic(fmt.Sprintf("there is no JWK for %T", public))
}

func encode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// must is good enough for a test program.
func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}
