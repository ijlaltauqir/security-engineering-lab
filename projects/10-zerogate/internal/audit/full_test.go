//go:build unix

package audit

import (
	"os/signal"
	"strings"
	"syscall"
	"testing"
)

// limitFiles makes the system refuse to write more into a file than this. It behaves like a full disk: the
// beginning of the line still fits. The function that comes back ends this.
func limitFiles(t *testing.T, size uint64) (end func()) {
	t.Helper()
	var before syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ) // otherwise, the system would stop us
	limited := before
	limited.Cur = size
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limited); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
			t.Fatal(err)
		}
		signal.Reset(syscall.SIGXFSZ)
	}
}

func TestTheDiskIsFull(t *testing.T) {
	c := newCompany(t)
	log := c.open()
	c.write(log, "a", "b")
	before := string(read(t, c.path))

	end := limitFiles(t, uint64(len(before)+10))
	for range 3 {
		if size, err := log.Write([]byte(`{"msg":"c"}` + "\n")); err == nil || size != 0 {
			t.Errorf("%d bytes, error %v", size, err)
		}
	}
	end()
	if got := string(read(t, c.path)); got != before {
		t.Errorf("a part of a line is in the log: %q", strings.TrimPrefix(got, before))
	}
	if written, lost := log.Count(); written != 2 || lost != 3 {
		t.Errorf("%d lines, %d lost", written, lost)
	}

	// Now there is space again. Nobody has changed anything, so there must be no alarm.
	c.write(log, "c")
	log.Close()
	c.check(3)
}

// After half a line, the gate must begin a new one. If this is not possible, it does not start.
func TestTheDiskIsFullAtTheStart(t *testing.T) {
	c := newCompany(t).with("a", "b")
	half := len(read(t, c.path)) - 20
	save(t, c.path, read(t, c.path)[:half])
	end := limitFiles(t, uint64(half))
	log, err := Open(c.path, c.state)
	end()
	if log != nil || err == nil {
		t.Errorf("error %v", err)
	}
	c.with("c")
	c.check(2, "audit.log, line 2: number 2 was changed")
}
