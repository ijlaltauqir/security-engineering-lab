package token

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
)

// inBubble runs a test with a clock that jumps, so an hour needs no time. The verifier runs, and has
// asked for its keys already.
func inBubble(t *testing.T, test func(t *testing.T, v *Verifier, provider *web, log *safeLog)) {
	synctest.Test(t, func(t *testing.T) {
		v, provider, log := start()
		ctx, stop := context.WithCancel(t.Context())
		go v.Run(ctx)
		synctest.Wait()
		test(t, v, provider, log)
		stop() // If Run did not end now, synctest would find a goroutine that is left over.
	})
}

func token(kid string) string {
	claims := with(alice(), map[string]any{"exp": time.Now().Add(100 * time.Hour).Unix()})
	return fakeidp.Sign(ecKey, with(head("ES256"), map[string]any{"kid": kid}), claims)
}

func TestANewKeyWorksAtOnce(t *testing.T) {
	inBubble(t, func(t *testing.T, v *Verifier, provider *web, _ *safeLog) {
		time.Sleep(time.Minute)
		provider.publish(fakeidp.JWK("ES256", stranger.Public()), fakeidp.JWK("new", ecKey.Public()))
		accepted(t, v, "the new key", token("new"), "alice")
		// The same name with another key: the old one must be gone.
		refused(t, v, "the old key", token("ES256"), "the signature is wrong")
		if provider.count() != 2 {
			t.Errorf("the provider was asked %d times, and not 2", provider.count())
		}
	})
}

// Somebody has stolen a key, and the provider takes it out of the list. Nobody comes with an unknown
// key, so only the clock can tell us.
func TestARemovedKeyIsSoonGone(t *testing.T) {
	inBubble(t, func(t *testing.T, v *Verifier, provider *web, _ *safeLog) {
		provider.publish(fakeidp.JWK("new", stranger.Public()))
		time.Sleep(5*time.Minute - time.Second)
		accepted(t, v, "before", token("ES256"), "alice")
		time.Sleep(2 * time.Second)
		refused(t, v, "after", token("ES256"), "no such key")
		provider.publish()
		time.Sleep(5 * time.Minute)
		refused(t, v, "the list is empty", token("new"), "no such key")
	})
}

// Each invented name could be a new key. Without the pause, an attacker could use us to attack the
// provider.
func TestInventedKeysDoNotFloodTheProvider(t *testing.T) {
	inBubble(t, func(t *testing.T, v *Verifier, provider *web, _ *safeLog) {
		for i := range 600 { // one minute
			refused(t, v, "invented", token(fmt.Sprint(i)), "no such key")
			time.Sleep(100 * time.Millisecond)
		}
		if asked := provider.count(); asked != 6 {
			t.Errorf("the provider was asked %d times, and not 6", asked)
		}
		// And a good key still works.
		accepted(t, v, "a good key", token("ES256"), "alice")
	})
}

func TestTheProviderDoesNotAnswer(t *testing.T) {
	inBubble(t, func(t *testing.T, v *Verifier, provider *web, log *safeLog) {
		provider.breakDown()
		time.Sleep(time.Hour)
		accepted(t, v, "after one hour", token("ES256"), "alice")
		if !strings.Contains(log.String(), `"level":"WARN","msg":"keys"`) ||
			!strings.Contains(log.String(), "nobody answers") {
			t.Errorf("the log says %s", log)
		}
		// Now the keys are too old. Otherwise, a stolen key would be good as long as somebody can stop
		// us from asking.
		time.Sleep(time.Second)
		if _, err := v.Verify(token("ES256")); !errors.Is(err, ErrNoKeys) {
			t.Errorf("after more than one hour: %v", err)
		}
		// From the first failure on, it asks again every 10 seconds: 55 minutes, and one second.
		if asked := provider.count(); asked < 325 || asked > 335 {
			t.Errorf("the provider was asked %d times", asked)
		}
		provider.publish(fakeidp.JWK("ES256", ecKey.Public()))
		time.Sleep(pause)
		accepted(t, v, "it works again", token("ES256"), "alice")
	})
}

func TestBadAnswersChangeNothing(t *testing.T) {
	stolen := string(must(json.Marshal(map[string]any{"keys": []any{fakeidp.JWK("evil", ecKey.Public())}})))
	for name, test := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"an error":    {500, stolen, "the status is 500"},
		"not there":   {404, stolen, "the status is 404"},
		"a redirect":  {302, stolen, "the status is 302"},
		"no JSON":     {200, "<html>", "invalid character"},
		"another one": {200, `{"error": "x"}`, `there is no list`},
		"too large":   {200, stolen + strings.Repeat(" ", 256<<10+1-len(stolen)), "larger than 262144 bytes"},
	} {
		inBubble(t, func(t *testing.T, v *Verifier, provider *web, log *safeLog) {
			provider.answer(test.status, test.body)
			time.Sleep(6 * time.Minute)
			accepted(t, v, name, token("ES256"), "alice")
			refused(t, v, name, token("evil"), "no such key")
			if !strings.Contains(log.String(), test.want) {
				t.Errorf("%s: the log says %s", name, log)
			}
			for _, address := range provider.addresses() {
				if address != keysURL {
					t.Errorf("%s: the gate asked %s", name, address)
				}
			}
		})
	}
	inBubble(t, func(t *testing.T, v *Verifier, provider *web, _ *safeLog) {
		provider.answer(200, stolen+strings.Repeat(" ", 256<<10-len(stolen)))
		time.Sleep(6 * time.Minute)
		accepted(t, v, "just small enough", token("evil"), "alice")
	})
}

// Both can start at the same time. Until the keys are there, nobody comes in.
func TestTheProviderStartsLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v, provider, _ := start()
		good := provider.body
		provider.breakDown()
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		go v.Run(ctx)
		time.Sleep(time.Second)
		if _, err := v.Verify(token("ES256")); !errors.Is(err, ErrNoKeys) {
			t.Errorf("without keys: %v", err)
		}
		provider.answer(200, good)
		time.Sleep(pause)
		accepted(t, v, "later", token("ES256"), "alice")
	})
}

func TestTheLogNamesTheKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v, provider, log := start()
		provider.publish(fakeidp.JWK("b", ecKey.Public()), fakeidp.JWK("a", edKey.Public()),
			map[string]any{"kid": "c", "kty": "oct"})
		v.keys.fetch()
		if !strings.Contains(log.String(), `"known":["a","b"]`) || !strings.Contains(log.String(), `\"c\": the type`) {
			t.Errorf("the log says %s", log)
		}
	})
}

func TestManyFirstTokensAskOnlyOnce(t *testing.T) {
	v, provider, _ := start()
	var group sync.WaitGroup
	for range 50 {
		group.Go(func() { accepted(t, v, "first", token("ES256"), "alice") })
	}
	group.Wait()
	if provider.count() != 1 {
		t.Errorf("the provider was asked %d times, and not once", provider.count())
	}
}

// Here, the provider has a real port, because synctest cannot wait for a lock.
func TestASlowProviderStopsNobodyWithAKnownKey(t *testing.T) {
	v, _, _ := start()
	v.keys.fetch()
	arrived, goOn := make(chan struct{}), make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-goOn
	}))
	defer slow.Close()
	v.keys.url, v.keys.client.Transport = slow.URL, nil
	v.keys.tried = time.Time{} // as if the pause was over

	waiting := make(chan error, 1)
	go func() {
		_, err := v.Verify(token("unknown"))
		waiting <- err
	}()
	<-arrived
	known := make(chan struct{})
	go func() {
		accepted(t, v, "a known key", token("ES256"), "alice")
		close(known)
	}()
	select {
	case <-known:
	case <-time.After(5 * time.Second):
		t.Error("it waits for the provider")
	}
	close(goOn)
	if err := <-waiting; !errors.Is(err, errUnknownKey) {
		t.Errorf("the unknown key: %v", err)
	}
}

// With real servers, to see that the address of the redirect gets no request.
func TestNoRedirects(t *testing.T) {
	v, _, _ := start()
	evil := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the gate has followed the redirect")
	}))
	defer evil.Close()
	redirect := httptest.NewServer(http.RedirectHandler(evil.URL, http.StatusFound))
	defer redirect.Close()
	v.keys.url, v.keys.client.Transport = redirect.URL, nil
	if _, _, err := v.keys.ask(); err == nil || !strings.Contains(err.Error(), "the status is 302") {
		t.Errorf("the error is %v", err)
	}
}

func TestAnAnswerThatBreaksOff(t *testing.T) {
	v, provider, _ := start()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(provider.body)+10))
		io.WriteString(w, provider.body)
	}))
	defer server.Close()
	v.keys.url, v.keys.client.Transport = server.URL, nil
	if _, _, err := v.keys.ask(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("the error is %v", err)
	}
}

// Nobody sees these from the outside, because Go never uses a proxy for 127.0.0.1.
func TestTheWayToTheProvider(t *testing.T) {
	client := newSource(config.Tokens{KeysURL: config.URL{URL: must(url.Parse(keysURL))}}, nil).client
	if client.Transport.(*http.Transport).Proxy != nil {
		t.Error("the keys could come from the proxy that is in the variable HTTP_PROXY")
	}
	if client.Timeout != 5*time.Second {
		t.Errorf("a slow provider has %s", client.Timeout)
	}
}
