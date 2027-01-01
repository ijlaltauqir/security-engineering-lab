package token

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

const (
	issuer  = "https://login.example.com"
	keysURL = "https://login.example.com/keys"
)

// One key of each kind, and one of somebody else. RSA keys are slow to make, so all tests share them.
var (
	rsaKey      = must(rsa.GenerateKey(rand.Reader, 2048))
	ecKey       = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	_, edKey, _ = ed25519.GenerateKey(rand.Reader)
	stranger    = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
)

// signers are the three algorithms. The name of the key is the name of the algorithm.
var signers = map[string]crypto.Signer{"RS256": rsaKey, "ES256": ecKey, "EdDSA": edKey}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// safeLog takes the log. One goroutine writes it while the test reads it.
type safeLog struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (l *safeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.data.Write(p)
}

func (l *safeLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.data.String()
}

// web is a provider without a network, so the tests can use the clock of synctest.
type web struct {
	mu     sync.Mutex
	status int
	body   string
	err    error
	asked  []string
}

func (w *web) RoundTrip(r *http.Request) (*http.Response, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked = append(w.asked, r.URL.String())
	if w.err != nil {
		return nil, w.err
	}
	return &http.Response{
		StatusCode: w.status,
		Header:     http.Header{"Location": {"http://evil.example/keys"}},
		Body:       io.NopCloser(strings.NewReader(w.body)),
		Request:    r,
	}, nil
}

// addresses are the ones that the gate has asked.
func (w *web) addresses() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.asked)
}

func (w *web) count() int {
	return len(w.addresses())
}

// answer changes what the provider says from now on.
func (w *web) answer(status int, body string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.status, w.body, w.err = status, body, nil
}

func (w *web) publish(keys ...map[string]any) {
	w.answer(200, string(must(json.Marshal(map[string]any{"keys": keys}))))
}

func (w *web) breakDown() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.err = errors.New("nobody answers")
}

// start makes a verifier that knows the three keys as soon as it asks.
func start() (*Verifier, *web, *safeLog) {
	address := must(url.Parse(keysURL))
	log := &safeLog{}
	v := New(config.Tokens{
		Issuer: issuer, Audience: "zerogate", KeysURL: config.URL{URL: address},
		Algorithms:  []string{"RS256", "ES256", "EdDSA"},
		Refresh:     config.Duration{Duration: 5 * time.Minute},
		StaleAfter:  config.Duration{Duration: time.Hour},
		GroupsClaim: "groups",
	}, slog.New(slog.NewJSONHandler(log, nil)))
	provider := &web{}
	all := []map[string]any{}
	for name, signer := range signers {
		all = append(all, fakeidp.JWK(name, signer.Public()))
	}
	provider.publish(all...)
	v.keys.client.Transport = provider
	return v, provider, log
}

func head(algorithm string) map[string]any {
	return map[string]any{"alg": algorithm, "kid": algorithm, "typ": "JWT"}
}

func alice() map[string]any {
	return map[string]any{
		"iss": issuer, "aud": "zerogate", "sub": "alice", "exp": time.Now().Add(time.Minute).Unix(),
	}
}

// with changes some values. A nil removes one.
func with(values map[string]any, changes map[string]any) map[string]any {
	maps.Copy(values, changes)
	maps.DeleteFunc(values, func(_ string, value any) bool { return value == nil })
	return values
}

func refused(t *testing.T, v *Verifier, name, text, want string) {
	t.Helper()
	who, err := v.Verify(text)
	if err == nil {
		t.Errorf("%s: this came through as %+v", name, who)
		return
	}
	if !reflect.DeepEqual(who, policy.Person{}) || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %+v, error %q, and not %q", name, who, err, want)
	}
}

func accepted(t *testing.T, v *Verifier, name, text, want string) {
	t.Helper()
	if who, err := v.Verify(text); err != nil || who.User != want {
		t.Errorf("%s: user %q, and not %q, error %v", name, who.User, want, err)
	}
}
