package limit

import (
	"sync"
	"time"
)

// Breaker is a circuit breaker for one service. If the service does not answer, each request waits for
// nothing, and keeps a place while it waits. So after some of them, the breaker opens: then the next ones
// get an error at once. From time to time, a few can try if the service works again.
//
// Most breakers count requests. This one counts different clients, because a page that is always too slow
// is enough for an attacker. He would open it again and again, and close the service for everybody.
type Breaker struct {
	clients int // so many different ones must get no answer
	pause   time.Duration

	mu    sync.Mutex
	open  bool
	began time.Time // open: when this pause began
	good  time.Time // the last time that the service has answered
	// Closed: who got no answer since then. Open: who has used his chance in this pause.
	tried map[string]bool
}

// NewBreaker opens after so many clients without an answer, and lets as many try again after each pause.
func NewBreaker(clients int, pause time.Duration) *Breaker {
	return &Breaker{clients: clients, pause: pause, tried: map[string]bool{}}
}

// Try gives 0 if this client may ask the service now, and otherwise how long he should wait.
func (b *Breaker) Try(client string) (wait time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open {
		return 0
	}
	now := time.Now()
	if now.Sub(b.began) >= b.pause {
		b.began = now
		clear(b.tried)
	}
	// Only one chance for each client. Otherwise, the attacker with the slow page would be faster than
	// all others, take every chance, and keep the breaker open.
	if b.tried[client] || len(b.tried) >= b.clients {
		return b.pause - now.Sub(b.began)
	}
	b.tried[client] = true
	return 0
}

// Done says if the service has answered a request, and when this request began. It gives true if this has
// opened or closed the breaker.
func (b *Breaker) Done(client string, began time.Time, answered bool) (changed bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if answered {
		changed = b.open
		b.open = false
		b.good = time.Now()
		clear(b.tried)
		return changed
	}
	// If the service hangs for a moment, the requests from this moment fail much later, and all together.
	// But if somebody got an answer after they began, they say nothing about now.
	if b.open || began.Before(b.good) {
		return false
	}
	b.tried[client] = true
	if len(b.tried) < b.clients {
		return false
	}
	b.open = true // tried is full, so the first pause is without a chance for anybody
	b.began = time.Now()
	return true
}

// IsOpen says if the service is closed at the moment, but for the few who can try.
func (b *Breaker) IsOpen() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.open
}
