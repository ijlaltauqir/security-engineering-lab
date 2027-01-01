package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const falseState = "the state is false, or from another log. So nobody can say if lines are missing at the end"

// These values are from a small program in Python. So a new version cannot make old logs look false.
func TestKnownLines(t *testing.T) {
	c := newCompany(t)
	first := Key{Number: 1}
	for i := range first.secret {
		first.secret[i] = byte(i)
	}
	save(t, c.key, first.text())
	save(t, c.state, first.text())
	log := c.open()
	for _, line := range []string{`{"msg":"first","path":"/a\"b"}`, `{"msg":"second"}`} {
		if size, err := log.Write([]byte(line + "\n")); err != nil || size != len(line)+1 {
			t.Fatalf("%d bytes, error %v", size, err)
		}
	}
	log.Close()
	want := `{"n":1,"msg":"first","path":"/a\"b","mac":"4415c15c5efe720c4c2a9d1fa3f7a4f47a098f2b260dd9e9fbbcdf4a1fa2cec4"}` + "\n" +
		`{"n":2,"msg":"second","mac":"54768c4d40fa5ec0616ed0180f36dbda408c67e088f2409db441a6aea59771fc"}` + "\n"
	if got := string(read(t, c.path)); got != want {
		t.Errorf("the log is\n%swant\n%s", got, want)
	}
	if got := string(read(t, c.state)); got != "00000000000000000003 705d6da2cda41a01f1fc51355139f9f1cf9f9ea9b63d14dcd0fe98bc203f799a\n" {
		t.Errorf("the state is %q", got)
	}
	c.check(2)
}

func TestTheLinesOfSlog(t *testing.T) {
	c := newCompany(t)
	log := c.open()
	evil := "/\",\"mac\":\"00\"}\n{\"n\":2,\"msg\":\"false\x00\xff"
	logger := slog.New(slog.NewJSONHandler(log, nil))
	logger.Info("request", "path", evil, "status", 200)
	logger.Warn("request", "removed", []string{"a"})
	if written, lost := log.Count(); written != 2 || lost != 0 {
		t.Errorf("%d lines, %d lost", written, lost)
	}
	log.Close()
	c.check(2)
	var line struct {
		N         int
		Path, Mac string
	}
	if err := json.Unmarshal(c.lines()[0], &line); err != nil || line.N != 1 || len(line.Mac) != 64 ||
		!strings.Contains(line.Path, `{"n":2,"msg":"false`) {
		t.Errorf("error %v, line %+v", err, line)
	}
}

func TestTheGateStartsAgain(t *testing.T) {
	c := newCompany(t).with("a", "b").with().with("c").with("d", "e")
	c.check(5)
	// There is only one key in the state, and it is not one of the old ones.
	first, err := readSecretKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	state := read(t, c.state)
	if len(state) != len(first.text()) || !bytes.Equal(state, first.forward(6).text()) {
		t.Errorf("the state is %q", state)
	}
}

// With larger limits in the settings, a path can have a million bytes, and in JSON up to six times more.
func TestAVeryLongLine(t *testing.T) {
	c := newCompany(t).with("a", strings.Repeat("x", 7_000_000)).with("b")
	c.check(3)
}

func TestOnlyWholeObjects(t *testing.T) {
	c := newCompany(t)
	log := c.open()
	for _, text := range []string{"", "\n", "{}\n", "{\"a\":1}", "text\n", "[1]\n", "{\"a\":1}\n{\"b\":2}\n", "{\"a\":1}\n\n"} {
		if size, err := log.Write([]byte(text)); err == nil || size != 0 {
			t.Errorf("%q: %d bytes, error %v", text, size, err)
		}
	}
	c.write(log, "a")
	if written, lost := log.Count(); written != 1 || lost != 8 {
		t.Errorf("%d lines, %d lost", written, lost)
	}
	log.Close()
	c.check(1)
}

// The gate writes a line, and then the state. If it is killed in between, the state is too old.
func TestKilledBeforeTheStateWasWritten(t *testing.T) {
	for behind := 1; behind <= 3; behind++ {
		c := newCompany(t).with("a", "b")
		old := read(t, c.state)
		c.with([]string{"c", "d", "e"}[:behind]...)
		save(t, c.state, old)
		c.check(2 + behind) // the state says less than the log, and this is no problem
		c.with("f")
		c.check(3 + behind)
	}
}

// Somebody can write into the log, but he does not know the key. This must not move the state.
func TestFalseLinesDoNotMoveTheState(t *testing.T) {
	c := newCompany(t).with("a", "b")
	false3 := strings.Replace(string(c.lines()[1]), `"n":2`, `"n":3`, 1)
	save(t, c.path, append(read(t, c.path), false3...))
	c.with("c")
	if written := strings.Count(string(read(t, c.path)), `"n":3`); written != 2 {
		t.Errorf("number 3 is there %d times", written)
	}
	c.check(2, "audit.log, line 3: number 3 was changed", "audit.log, line 4: number 3 is there twice, or at the wrong place")
}

// The computer has lost its power in the middle of a line.
func TestHalfALine(t *testing.T) {
	c := newCompany(t).with("a", "b", "c")
	save(t, c.path, read(t, c.path)[:len(read(t, c.path))-20])
	c.with("d", "e")
	c.check(4, "audit.log, line 3: number 3 was changed")
}

func TestTheLogIsMoved(t *testing.T) {
	c := newCompany(t)
	log := c.open()
	c.write(log, "a", "b")
	if !log.unsaved {
		t.Error("the lines are new, and it does not know that it must save them")
	}
	if log.Care() {
		t.Error("nobody has moved it")
	}
	if log.unsaved {
		t.Error("the lines are saved, and it would save them again every second")
	}
	old := c.path + ".1"
	if err := os.Rename(c.path, old); err != nil {
		t.Fatal(err)
	}
	c.write(log, "c") // it goes into the old file
	if !log.Care() || log.Care() {
		t.Error("it was moved one time")
	}
	c.write(log, "d")
	c.checkFiles(4, nil, old, c.path)
	c.check(1, "audit.log, line 1: before it, the numbers 1 to 3 are missing")

	// Somebody deletes it. What is gone is gone, but everybody can see this.
	if err := os.Remove(c.path); err != nil {
		t.Fatal(err)
	}
	if !log.Care() {
		t.Error("it was deleted")
	}
	c.write(log, "e")
	log.Close()
	c.checkFiles(4, []string{"audit.log, line 1: before it, number 4 is missing"}, old, c.path)
}

// While the files are not right, each line is an error. Afterwards, everything goes on.
func TestTheLogCannotBeOpenedAgain(t *testing.T) {
	c := newCompany(t)
	log := c.open()
	c.write(log, "a")
	if err := os.Remove(c.path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(c.path, 0o700); err != nil {
		t.Fatal(err)
	}
	if log.Care() {
		t.Error("there is no new file")
	}
	if size, err := log.Write([]byte(`{"msg":"b"}` + "\n")); err == nil || size != 0 {
		t.Errorf("%d bytes, error %v", size, err)
	}
	if err := os.Remove(c.path); err != nil {
		t.Fatal(err)
	}
	if !log.Care() {
		t.Error("there is a new file")
	}
	c.write(log, "b")
	if written, lost := log.Count(); written != 2 || lost != 1 {
		t.Errorf("%d lines, %d lost", written, lost)
	}
	log.Close()
	c.check(1, "audit.log, line 1: before it, number 1 is missing")
}

// A disk that cannot save anything. Nobody may go on as if the lines were safe, and the next look tries it again.
func TestTheDiskDoesNotSave(t *testing.T) {
	c := newCompany(t)
	log := c.open()
	c.write(log, "a")
	good := log.state
	log.state, _ = os.Open(os.DevNull)
	log.state.Close()
	for range 2 {
		log.Care()
		if _, err := log.Write([]byte(`{"msg":"b"}` + "\n")); err == nil {
			t.Error("this line is not safe")
		}
	}
	log.state = good
	log.Care()
	c.write(log, "b")
	log.Close()
	c.check(2)
	log.Care()
	if _, err := log.Write([]byte(`{"msg":"c"}` + "\n")); err == nil {
		t.Error("it is closed")
	}
	c.check(2)
}

func TestTwoGates(t *testing.T) {
	c := newCompany(t)
	log := c.open()
	if _, err := Open(c.path, c.state); err == nil || !strings.Contains(err.Error(), "another gate uses this file") {
		t.Errorf("error %v", err)
	}
	c.write(log, "a")
	log.Close()
	c.with("b")
	c.check(2)
}

func TestBadFiles(t *testing.T) {
	good := strings.Repeat("ab", 32) + "\n"
	for _, test := range []struct {
		name   string
		change func(c company) error
		want   string
	}{
		{"no state", func(c company) error { return os.Remove(c.state) }, "zerogate new-log makes this file"},
		{"a state for everybody", func(c company) error { return os.Chmod(c.state, 0o640) }, "other users can read it"},
		{"an empty state", func(c company) error { return os.Truncate(c.state, 0) }, "not a file from new-log"},
		{"half a state", func(c company) error { return os.Truncate(c.state, 50) }, "not a file from new-log"},
		{"number 0", func(c company) error { return os.WriteFile(c.state, []byte("0 "+good), 0) }, "not a file from new-log"},
		{"number -1", func(c company) error { return os.WriteFile(c.state, []byte("-1 "+good), 0) }, "not a file from new-log"},
		{"a number without an end", func(c company) error {
			return os.WriteFile(c.state, []byte("99999999999999999999 "+good), 0)
		}, "not a file from new-log"},
		{"one digit more", func(c company) error { return os.WriteFile(c.state, []byte("1 a"+good), 0) }, "not a file from new-log"},
		{"a longer key", func(c company) error { return os.WriteFile(c.state, []byte("1 ab"+good), 0) }, "not a file from new-log"},
		{"no hex", func(c company) error { return os.WriteFile(c.state, []byte("1 xy"+good[2:]), 0) }, "not a file from new-log"},
		{"a large state", func(c company) error { return os.Truncate(c.state, 2000) }, "larger than 1024 bytes"},
		{"a folder", func(c company) error { return os.Mkdir(c.path, 0o700) }, "is a directory"},
		{"nothing stays there", func(c company) error { return os.Symlink(os.DevNull, c.path) }, "this is not a normal file"},
		{"a line without an end", func(c company) error {
			return os.WriteFile(c.path, bytes.Repeat([]byte("x"), maxLine+1), 0o600)
		}, "token too long"},
	} {
		c := newCompany(t)
		if err := test.change(c); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(c.state)
		log, err := Open(c.path, c.state)
		if log != nil || err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error %v, and not %q", test.name, err, test.want)
		}
		if secret := strings.TrimSpace(string(before)); err != nil && len(secret) > 30 && strings.Contains(err.Error(), secret[len(secret)-10:]) {
			t.Errorf("%s: the key is in the message: %v", test.name, err)
		}
		// It has also closed everything. Otherwise, the second try would find the lock of the first one.
		if _, again := Open(c.path, c.state); again == nil || strings.Contains(again.Error(), "another gate") {
			t.Errorf("%s: the second time, the error is %v", test.name, again)
		}
	}
}

func TestCreate(t *testing.T) {
	c := newCompany(t)
	key, state := read(t, c.key), read(t, c.state)
	if !bytes.Equal(key, state) || !strings.HasPrefix(string(key), "00000000000000000001 ") || len(key) != 86 {
		t.Errorf("key %q, state %q", key, state)
	}
	for _, path := range []string{c.key, c.state} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, error %v", path, info.Mode(), err)
		}
	}
	if other := read(t, newCompany(t).key); bytes.Equal(other, key) {
		t.Error("two logs have the same key")
	}

	// It never writes over a key, and it leaves no state without a key.
	other := filepath.Join(t.TempDir(), "other")
	for _, try := range [][2]string{{c.key, c.state}, {other, c.state}, {c.key, other}, {other + "/no/key", other}} {
		if err := Create(try[0], try[1]); err == nil {
			t.Errorf("%q: there is no error", try)
		}
		if _, err := os.Stat(other); err == nil {
			t.Errorf("%q: one of two files is there", try)
		}
	}
	if !bytes.Equal(read(t, c.key), key) || !bytes.Equal(read(t, c.state), state) {
		t.Error("the files have changed")
	}
}

func TestManyAtTheSameTime(t *testing.T) {
	c := newCompany(t)
	log := c.open()
	var writers, care sync.WaitGroup
	stop := make(chan struct{})
	care.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				os.Rename(c.path, fmt.Sprintf("%s.%03d", c.path, i))
				log.Care()
				log.Count()
			}
		}
	})
	for range 8 {
		writers.Go(func() {
			for range 250 {
				if _, err := log.Write([]byte(`{"msg":"x"}` + "\n")); err != nil {
					t.Error(err)
				}
			}
		})
	}
	writers.Wait()
	close(stop)
	care.Wait()
	log.Close()
	files, err := filepath.Glob(c.path + ".*")
	if err != nil || len(files) == 0 {
		t.Fatalf("files %q, error %v", files, err)
	}
	if _, err := os.Stat(c.path); err == nil {
		files = append(files, c.path)
	}
	c.checkFiles(2000, nil, files...)
}
