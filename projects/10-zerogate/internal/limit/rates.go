// Package limit makes sure that one client cannot take everything, and that one service that does not
// answer does not stop the others.
package limit

import (
	"sync"
	"time"
)

// maxClients is how many new clients one Rates remembers until it forgets the old ones. Otherwise, an
// attacker with very many addresses could fill the memory.
const maxClients = 100_000

// everybodyElse is the name for all clients who come when there is no space left for new names.
const everybodyElse = ""

// Rates limits how many requests each client can send. This is a token bucket, but written as time: each
// request costs some time, such as 50 ms, and nobody can owe more than "most", such as 10 s. So there is
// only one number for each client, and nothing that must run in the background to fill the buckets.
type Rates struct {
	cost time.Duration
	most time.Duration

	mu sync.Mutex
	// For each client, the moment when he will owe nothing more. There are two halves, see forget.
	recent map[string]time.Time
	older  map[string]time.Time
	turned time.Time
}

// NewRates allows so many requests in a minute. After a quiet time, burst of them can come at once.
func NewRates(perMinute, burst int) *Rates {
	cost := time.Minute / time.Duration(perMinute)
	return &Rates{cost: cost, most: cost * time.Duration(burst), recent: map[string]time.Time{}}
}

// Allow counts one request of this client, and gives 0. If it is one too many, it does not count, and the
// answer is how long he must wait for the next one.
func (r *Rates) Allow(client string) (wait time.Duration) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.forget(now)
	free, known := r.recent[client]
	if !known {
		free, known = r.older[client]
	}
	if !known && len(r.recent) >= maxClients {
		// Not "refuse everybody who is new", and also not "let everybody in": they share one limit.
		client = everybodyElse
		free = r.recent[client]
	}
	if free.Before(now) {
		free = now
	}
	free = free.Add(r.cost)
	if wait = free.Sub(now) - r.most; wait > 0 {
		return wait
	}
	r.recent[client] = free
	return 0
}

// forget throws away clients who owe nothing. For them, it makes no difference if we know them. Nobody
// owes more than "most", so who was not here for this time is one of them. With two halves, we find them
// without looking at each one: an attacker with many addresses would make this slow.
func (r *Rates) forget(now time.Time) {
	if now.Sub(r.turned) >= r.most {
		r.older, r.recent = r.recent, map[string]time.Time{}
		r.turned = now
	}
}
