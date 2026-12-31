package gate

import (
	"errors"
	"io"
	"net/http"
	"sync"
)

// clientBody remembers why the body broke off. Without it, a client who is too slow or sends too
// much would look like an upstream that does not work.
type clientBody struct {
	io.ReadCloser

	mu  sync.Mutex // the transport reads the body in another goroutine
	err error
}

func (b *clientBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.ReadCloser.Read(p)
	// After an error of the upstream, the transport closes the body, and can still try to read it.
	// This is not the fault of the client.
	if err != nil && err != io.EOF && !errors.Is(err, http.ErrBodyReadAfterClose) && b.err == nil {
		b.err = err
	}
	return n, err
}

// problem is nil if the client has done nothing wrong.
func (b *clientBody) problem() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}
