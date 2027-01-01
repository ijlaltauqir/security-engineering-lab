package audit

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sync"
)

// Log is the open log of a gate. It is an io.Writer for slog, and each line that it gets must be one JSON object.
type Log struct {
	path  string
	state *os.File

	mu      sync.Mutex
	file    *os.File
	next    Key
	unsaved bool   // some lines are maybe not on the disk
	failed  error  // the last look at the files found a problem
	lost    uint64 // so many lines could not be written
}

// Open goes on with a log. The state must be there already, see Create.
func Open(path, statePath string) (*Log, error) {
	state, err := os.OpenFile(statePath, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("%w (zerogate new-log makes this file)", err)
	}
	l := &Log{path: path, state: state}
	if err := l.start(statePath); err != nil {
		state.Close()
		return nil, err
	}
	return l, nil
}

func (l *Log) start(statePath string) (err error) {
	if err := lock(l.state); err != nil {
		return err
	}
	if l.next, err = readSecretKey(statePath); err != nil {
		return err
	}
	if l.file, err = openLog(l.path); err != nil {
		return err
	}
	if err := l.catchUp(); err != nil {
		l.file.Close()
		return fmt.Errorf("%s: %w", l.path, err)
	}
	return nil
}

func openLog(path string) (*os.File, error) {
	// With O_APPEND, a line always goes to the end, also if somebody has just made the file shorter.
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s: this is not a normal file, so nobody could read the log later", path)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// catchUp makes the state fit to the log. A line is written first, and then the state. So if the gate was
// killed in between, there is one line more than the state knows.
func (l *Log) catchUp() error {
	complete := true
	found := lines(l.file)
	for found.Scan() {
		line := found.Bytes()
		complete = bytes.HasSuffix(line, []byte("\n"))
		if numberOf(line) == l.next.Number && l.next.made(line) {
			l.next = l.next.next()
		}
	}
	if err := found.Err(); err != nil {
		return err
	}
	if !complete {
		// The computer lost its power in the middle of a line. The next line must not be a part of it.
		if _, err := l.file.Write([]byte("\n")); err != nil {
			return err
		}
	}
	return l.saveState()
}

// saveState writes the next key over the old one.
func (l *Log) saveState() error {
	_, err := l.state.WriteAt(l.next.text(), 0)
	return err
}

// Write adds one line. If there is an error, nobody may believe that the line is in the log.
func (l *Log) Write(line []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.add(line); err != nil {
		l.lost++
		return 0, err
	}
	return len(line), nil
}

func (l *Log) add(line []byte) error {
	if l.failed != nil {
		return l.failed
	}
	if !bytes.HasPrefix(line, []byte(`{"`)) || bytes.Index(line, []byte("}\n")) != len(line)-2 {
		return errors.New("this is not one line with a JSON object")
	}
	if written, err := l.file.Write(l.next.sign(line)); err != nil {
		l.cutOff(written)
		return err
	}
	l.unsaved = true
	l.next = l.next.next()
	return l.saveState()
}

// cutOff takes the beginning of a line away that did not fit on the disk. Otherwise, the next line would be a part
// of it, and it would look as if somebody had changed the log.
func (l *Log) cutOff(written int) {
	if info, err := l.file.Stat(); err == nil && written > 0 {
		l.file.Truncate(info.Size() - int64(written))
	}
}

// Care brings the last lines to the disk, and looks if the log is still at its place. If one of this is not
// possible, Write gives an error until it is. If it has made a new file, moved is true. Only one goroutine may call it.
func (l *Log) Care() (moved bool) {
	saveErr := l.save()
	moved, err := l.follow()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failed = errors.Join(saveErr, err)
	return moved
}

func (l *Log) save() error {
	l.mu.Lock()
	file, unsaved := l.file, l.unsaved
	l.unsaved = false
	l.mu.Unlock()
	if !unsaved {
		return nil
	}
	// A disk needs some milliseconds for this, so nobody must wait for it.
	err := errors.Join(file.Sync(), l.state.Sync())
	if err != nil {
		l.mu.Lock()
		l.unsaved = true
		l.mu.Unlock()
	}
	return err
}

// follow opens a new file if somebody has moved or deleted the log. Otherwise, all new lines would go into a file
// that nobody can find any more. Who deletes the log would also hide everything that comes after it.
func (l *Log) follow() (moved bool, err error) {
	mine, err := l.file.Stat()
	if err != nil {
		return false, err
	}
	if there, err := os.Stat(l.path); err == nil && os.SameFile(mine, there) {
		return false, nil
	}
	file, err := openLog(l.path)
	if err != nil {
		return false, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	old := l.file
	l.file = file
	return true, errors.Join(old.Sync(), old.Close())
}

// Count says how many lines the log has, and how many could not be written since the start.
func (l *Log) Count() (written, lost uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.next.Number - 1, l.lost
}

// Close brings everything to the disk. After it, Write gives an error.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(l.file.Sync(), l.state.Sync(), l.file.Close(), l.state.Close())
}
