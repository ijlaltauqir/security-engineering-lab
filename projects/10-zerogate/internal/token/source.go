package token

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
)

const (
	maxKeysBytes = 256 << 10
	fetchTime    = 5 * time.Second

	// An attacker can invent names of keys, and each new name is a reason to ask the provider. So
	// there is a pause between two questions.
	pause = 10 * time.Second
)

// ErrNoKeys means that we cannot check anybody now. This is not the fault of the client.
var ErrNoKeys = errors.New("there are no keys of the identity provider, or they are too old")

var errUnknownKey = errors.New("the provider has no such key")

// source has the public keys of the provider, and fetches them again and again. So we notice a new
// key, and also that an old one is gone, maybe because somebody has stolen it.
type source struct {
	url        string
	refresh    time.Duration
	staleAfter time.Duration
	client     *http.Client
	log        *slog.Logger

	fetching sync.Mutex // Only one goroutine asks the provider. This lock is also for tried.
	tried    time.Time

	// Another lock, so that nobody with a known key waits for a slow provider.
	mu      sync.RWMutex
	keys    map[string]key
	fetched time.Time // the last time that it worked
}

func newSource(cfg config.Tokens, log *slog.Logger) *source {
	return &source{
		url:        cfg.KeysURL.String(),
		refresh:    cfg.Refresh.Duration,
		staleAfter: cfg.StaleAfter.Duration,
		log:        log,
		client: &http.Client{
			Timeout: fetchTime,
			// Like in the gate, no proxy from the variable HTTP_PROXY.
			Transport: &http.Transport{MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true},
			// A redirect could lead away from https, and then somebody on the way could give us
			// his own keys. So it stays an answer with the status 302, and this is an error.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// run fetches the keys until ctx is over.
func (s *source) run(ctx context.Context) {
	for {
		s.fetch()
		s.mu.RLock()
		next := time.Until(s.fetched.Add(s.refresh))
		s.mu.RUnlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(next, pause)): // If it did not work, next is in the past.
		}
	}
}

// find gives the key with this name. If we do not know it, the provider may have a new one.
func (s *source) find(id string) (key, error) {
	found, err := s.look(id)
	if err != nil {
		s.fetch()
		found, err = s.look(id)
	}
	return found, err
}

func (s *source) look(id string) (key, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	// Old keys are good for a while, so that we survive a short problem of the provider. But not for
	// ever. Otherwise, who has stolen a key only needs to keep us away from the provider.
	if s.fetched.IsZero() || time.Since(s.fetched) > s.staleAfter {
		return key{}, ErrNoKeys
	}
	found, ok := s.keys[id]
	if !ok {
		return key{}, errUnknownKey
	}
	return found, nil
}

// fetch asks the provider, but not if somebody has just done this. It does not know the request that
// needs the key. Otherwise, an attacker could start a fetch and leave, and it would break off for
// everybody who waits for it.
func (s *source) fetch() {
	s.fetching.Lock()
	defer s.fetching.Unlock()
	if !s.tried.IsZero() && time.Since(s.tried) < pause {
		return
	}
	keys, ignored, err := s.ask()
	s.tried = time.Now()
	if err != nil {
		s.log.Warn("keys", "url", s.url, "problem", err.Error())
		return // the old keys stay
	}
	s.mu.Lock()
	s.keys, s.fetched = keys, s.tried
	s.mu.Unlock()
	s.log.Info("keys", "url", s.url, "known", slices.Sorted(maps.Keys(keys)), "ignored", ignored)
}

func (s *source) ask() (map[string]key, []string, error) {
	answer, err := s.client.Get(s.url)
	if err != nil {
		return nil, nil, err
	}
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("the status is %d, and not 200", answer.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(answer.Body, maxKeysBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxKeysBytes {
		return nil, nil, fmt.Errorf("the keys are larger than %d bytes", maxKeysBytes)
	}
	return parseKeys(data)
}
