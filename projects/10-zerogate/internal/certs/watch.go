package certs

import (
	"log/slog"
	"sync/atomic"
)

// Watched is the content of some files, which can change while the gate works. A certificate is often
// only good for some weeks, and nobody wants to stop the gate for a new one.
type Watched struct {
	files   Files
	hosts   []string
	log     *slog.Logger
	content atomic.Pointer[Content]
	problem string // the last one in the log. Only Refresh needs it
}

// Open reads the files for the first time. Here, each problem is an error. The hosts are the names that
// our certificate must be good for.
func Open(files Files, hosts []string, log *slog.Logger) (*Watched, error) {
	content, err := files.read(hosts)
	if err != nil {
		return nil, err
	}
	w := &Watched{files: files, hosts: hosts, log: log}
	w.take(content)
	return w, nil
}

// Content is what we have now.
func (w *Watched) Content() Content {
	return *w.content.Load()
}

// Refresh reads the files again, and says if something is new. If there is a problem, everything stays as
// it was: a gate with the old certificate is better than no gate. Only one goroutine may call it.
func (w *Watched) Refresh() (changed bool) {
	content, err := w.files.read(w.hosts)
	if err != nil {
		// The same problem comes again and again until somebody repairs it, and one line is enough.
		if problem := err.Error(); problem != w.problem {
			w.problem = problem
			w.log.Warn("certificates", "problem", problem+". The old ones stay")
		}
		return false
	}
	w.problem = ""
	if content.same(w.Content()) {
		return false
	}
	w.take(content)
	return true
}

func (w *Watched) take(content Content) {
	w.content.Store(&content)
	values := []any{}
	if content.Own != nil {
		values = append(values, "certificate", w.files.Certificate, "until", content.Own.Leaf.NotAfter)
	}
	if content.CA != nil {
		values = append(values, "ca", w.files.CA)
	}
	w.log.Info("certificates", values...)
}
