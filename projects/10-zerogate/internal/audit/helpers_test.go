package audit

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// company has the files of one audit log.
type company struct {
	t                *testing.T
	key, state, path string
}

func newCompany(t *testing.T) company {
	t.Helper()
	folder := t.TempDir()
	c := company{t, filepath.Join(folder, "audit.key"), filepath.Join(folder, "audit.state"), filepath.Join(folder, "audit.log")}
	if err := Create(c.key, c.state); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c company) open() *Log {
	c.t.Helper()
	log, err := Open(c.path, c.state)
	if err != nil {
		c.t.Fatal(err)
	}
	return log
}

func (c company) write(log *Log, messages ...string) {
	c.t.Helper()
	for _, message := range messages {
		if _, err := log.Write(fmt.Appendf(nil, "{%q:%q}\n", "msg", message)); err != nil {
			c.t.Fatal(err)
		}
	}
}

// with is a log that was written and closed.
func (c company) with(messages ...string) company {
	c.t.Helper()
	log := c.open()
	c.write(log, messages...)
	if err := log.Close(); err != nil {
		c.t.Fatal(err)
	}
	return c
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func save(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (c company) lines() [][]byte {
	c.t.Helper()
	all := bytes.SplitAfter(read(c.t, c.path), []byte("\n"))
	return all[:len(all)-1] // the last one is what comes after the last line break: nothing
}

// check verifies the log. The problems come without the path, one in each line.
func (c company) check(wantGood int, wantProblems ...string) {
	c.t.Helper()
	c.checkFiles(wantGood, wantProblems, c.path)
}

func (c company) checkFiles(wantGood int, wantProblems []string, paths ...string) {
	c.t.Helper()
	var out strings.Builder
	good, problems, err := Verify(c.key, c.state, paths, &out)
	if err != nil {
		c.t.Errorf("error %v", err)
	}
	want := ""
	for _, problem := range wantProblems {
		want += "WRONG  " + problem + "\n"
	}
	got := strings.ReplaceAll(out.String(), filepath.Dir(c.path)+string(filepath.Separator), "")
	if good != wantGood || problems != len(wantProblems) || got != want {
		c.t.Errorf("%d good lines, and not %d. %d problems:\n%swant:\n%s", good, wantGood, problems, got, want)
	}
}
