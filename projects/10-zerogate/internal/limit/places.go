package limit

import (
	"errors"
	"sync"
)

var (
	// ErrTooMany means that this client has too many open at the same time.
	ErrTooMany = errors.New("this client has too many open at the same time")
	// ErrFull means that all clients together have too many.
	ErrFull = errors.New("all clients together have too many open at the same time")
)

// Places counts what is open at the same time: the requests of a user, or the connections of an address.
// A Rates alone is not enough, because a few requests that never end also take everything.
type Places struct {
	each, all int

	mu    sync.Mutex
	open  map[string]int
	total int
}

// NewPlaces has so many places for each client, and so many for all of them together.
func NewPlaces(each, all int) *Places {
	return &Places{each: each, all: all, open: map[string]int{}}
}

// Enter takes one place. Also after an error, the client must leave again. So there is always one Leave for
// one Enter, and nobody must remember how it went.
func (p *Places) Enter(client string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.open[client]++
	p.total++
	switch {
	case p.open[client] > p.each:
		return ErrTooMany
	case p.total > p.all:
		return ErrFull
	}
	return nil
}

// Leave gives the place back.
func (p *Places) Leave(client string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total--
	p.open[client]--
	if p.open[client] == 0 {
		delete(p.open, client) // otherwise, the map would grow for ever
	}
}

// Total says how many are open now.
func (p *Places) Total() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.total
}
