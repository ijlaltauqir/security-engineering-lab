package audit

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Somebody can change the log, but he has no key.
func TestNobodyCanChangeTheLog(t *testing.T) {
	text := func(all [][]byte) []byte { return slices.Concat(all...) }
	for _, test := range []struct {
		name     string
		change   func(l [][]byte) []byte
		good     int
		problems []string
	}{
		{"another user", func(l [][]byte) []byte { return bytes.Replace(text(l), []byte("three"), []byte("THREE"), 1) },
			4, []string{"line 3: number 3 was changed"}},
		{"two lines are gone", func(l [][]byte) []byte { return text(slices.Delete(l, 1, 3)) },
			3, []string{"line 2: before it, the numbers 2 to 3 are missing"}},
		{"the first line is gone", func(l [][]byte) []byte { return text(l[1:]) },
			4, []string{"line 1: before it, number 1 is missing"}},
		{"the last line is gone", func(l [][]byte) []byte { return text(l[:4]) },
			4, []string{"at the end, number 5 is missing"}},
		{"the last lines are gone", func(l [][]byte) []byte { return text(l[:1]) },
			1, []string{"at the end, the numbers 2 to 5 are missing"}},
		{"everything is gone", func([][]byte) []byte { return nil },
			0, []string{"at the end, the numbers 1 to 5 are missing"}},
		{"another order", func(l [][]byte) []byte { l[1], l[2] = l[2], l[1]; return text(l) },
			4, []string{"line 2: before it, number 2 is missing", "line 3: number 2 is there twice, or at the wrong place"}},
		{"one line twice", func(l [][]byte) []byte { return text(slices.Insert(l, 3, l[2])) },
			5, []string{"line 4: number 3 is there twice, or at the wrong place"}},
		{"another number", func(l [][]byte) []byte { return bytes.Replace(text(l), []byte(`"n":3`), []byte(`"n":4`), 1) },
			4, []string{"line 3: number 4 was changed", "line 4: before it, number 3 is missing"}},
		{"an empty line", func(l [][]byte) []byte { return text(slices.Insert(l, 3, []byte("\n"))) },
			5, []string{"line 4: this is not a line of the gate, or it is damaged"}},
		{"no number", func(l [][]byte) []byte { return bytes.Replace(text(l), []byte(`"n":3,`), nil, 1) },
			4, []string{"line 3: this is not a line of the gate, or it is damaged", "line 4: before it, number 3 is missing"}},
		{"only a number", func(l [][]byte) []byte { l[2] = []byte("{\"n\":3,\n"); return text(l) },
			4, []string{"line 3: number 3 was changed"}},
		{"Windows", func(l [][]byte) []byte { return bytes.Replace(text(l), []byte("}\n"), []byte("}\r\n"), 1) },
			4, []string{"line 1: number 1 was changed"}},
		{"the last line break", func(l [][]byte) []byte { return bytes.TrimSuffix(text(l), []byte("\n")) },
			4, []string{"line 5: number 5 was changed"}},
		{"more at the end", func(l [][]byte) []byte { return append(text(l), "x"...) },
			5, []string{"line 6: this is not a line of the gate, or it is damaged"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := newCompany(t).with("one", "two", "three", "four", "five")
			save(t, c.path, test.change(c.lines()))
			for i, problem := range test.problems {
				if strings.HasPrefix(problem, "line") {
					test.problems[i] = "audit.log, " + problem
				}
			}
			c.check(test.good, test.problems...)
			// It is the same if the gate goes on, but then no line is missing at the end.
			if strings.HasPrefix(test.problems[0], "audit.log, ") && test.name != "the last line break" {
				c.with("six")
				c.check(test.good+1, test.problems...)
			}
		})
	}
}

func TestEachByteCounts(t *testing.T) {
	c := newCompany(t).with("one", "two")
	good := read(t, c.path)
	for i := range good {
		for _, other := range []byte{good[i] ^ 1, good[i] ^ 0x20, '\n', 0} {
			if other == good[i] {
				continue
			}
			bad := bytes.Clone(good)
			bad[i] = other
			save(t, c.path, bad)
			if _, problems, err := Verify(c.key, c.state, []string{c.path}, &strings.Builder{}); err != nil || problems == 0 {
				t.Errorf("byte %d is %q, and not %q: %d problems, error %v", i, other, good[i], problems, err)
			}
		}
	}
	save(t, c.path, good)
	c.check(2)
}

// This attacker has all files of the gate, also its state. So he can write false new lines. But he cannot
// change what was there before he came.
func TestWhoHasTheStateCannotChangeThePast(t *testing.T) {
	c := newCompany(t).with("one", "two", "mallory", "four")
	all := c.lines()
	stolen, err := readSecretKey(c.state)
	if err != nil || stolen.Number != 5 {
		t.Fatalf("number %d, error %v", stolen.Number, err)
	}
	numbered := func(number uint64) Key { return Key{number, stolen.secret} }
	line := []byte(`{"msg":"alice"}` + "\n")

	// He writes line 3 again, with the best key that he has.
	save(t, c.path, slices.Concat(all[0], all[1], numbered(3).sign(line), all[3]))
	c.check(3, "audit.log, line 3: number 3 was changed")

	// He cuts off the end, and says that there never was more.
	save(t, c.path, slices.Concat(all[0], all[1]))
	for _, state := range []Key{numbered(3), {Number: 3}, numbered(3).next(), numbered(2)} {
		save(t, c.state, state.text())
		c.check(2, falseState)
	}
	// And the gate goes on after this.
	save(t, c.state, numbered(3).text())
	c.with("five")
	c.check(2, "audit.log, line 3: number 3 was changed", falseState)

	// He begins a new log, but he does not know the first key.
	other := newCompany(t).with("one", "two")
	save(t, c.path, read(t, other.path))
	save(t, c.state, read(t, other.state))
	c.check(0, "audit.log, line 1: number 1 was changed", "audit.log, line 2: number 2 was changed", falseState)

	// The honest limit: with the state, he can go on as if he was the gate.
	save(t, c.path, slices.Concat(all...))
	save(t, c.state, stolen.text())
	c.with("this is a lie")
	c.check(5)
}

func TestTheStateIsMissing(t *testing.T) {
	c := newCompany(t).with("one", "two")
	if err := os.Remove(c.state); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	good, problems, err := Verify(c.key, c.state, []string{c.path}, &out)
	if good != 2 || problems != 1 || err != nil || !strings.Contains(out.String(), "no such file") ||
		!strings.Contains(out.String(), "nobody can say if lines are missing at the end") {
		t.Errorf("%d good, %d problems, error %v: %s", good, problems, err, &out)
	}
	// On the computer where somebody verifies the log, the copy of the state can have other permissions.
	c = newCompany(t).with("one")
	if err := os.Chmod(c.state, 0o644); err != nil {
		t.Fatal(err)
	}
	c.check(1)
}

// It could not look, and this is never the same as "everything is good".
func TestVerifyCannotRead(t *testing.T) {
	c := newCompany(t).with("one")
	if err := os.WriteFile(c.path+".long", bytes.Repeat([]byte("x"), maxLine+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ key, log, want string }{
		{c.key + ".missing", c.path, "no such file"},
		{c.key, c.path + ".missing", "no such file"},
		{c.key, t.TempDir(), "is a directory"},
		{c.key, c.path + ".long", "token too long"},
		{c.path, c.path, "this is not a file from new-log"},
		{c.state, c.path, "this is a state, and not the key"},
	} {
		if _, _, err := Verify(test.key, c.state, []string{test.log}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s, %s: error %v, and not %q", test.key, test.log, err, test.want)
		}
	}
	if err := os.Chmod(c.key, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(c.key, c.state, []string{c.path}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "other users can read it") {
		t.Errorf("error %v", err)
	}
}

// An attacker wants that we calculate for years, or that we do not see the important line between a million others.
func TestFalseNumbersDoNotStopTheCheck(t *testing.T) {
	c := newCompany(t).with("one", "two")
	began := time.Now()
	good := read(t, c.path)
	for _, number := range []string{"1000000000000000000", "18446744073709551615"} {
		save(t, c.path, bytes.Replace(good, []byte(`"n":1`), []byte(`"n":`+number), 1))
		c.check(1, "audit.log, line 1: number "+number+" is much too high", "audit.log, line 2: before it, number 1 is missing")
	}
	save(t, c.path, bytes.Replace(good, []byte(`"n":1`), []byte(`"n":18446744073709551616`), 1))
	c.check(1, "audit.log, line 1: this is not a line of the gate, or it is damaged", "audit.log, line 2: before it, number 1 is missing")

	save(t, c.path, good)
	save(t, c.state, Key{Number: 1 << 60}.text())
	c.check(2, "the state says that number 1152921504606846976 comes next, and this is much too high")
	if needed := time.Since(began); needed > 5*time.Second {
		t.Errorf("it needed %s", needed)
	}

	save(t, c.path, bytes.Repeat([]byte("\x1b[2J\n"), 100_000))
	var out strings.Builder
	_, problems, err := Verify(c.key, c.state, []string{c.path, c.path}, &out)
	if problems < maxProblems || err != nil || strings.Count(out.String(), "\n") != maxProblems+1 ||
		!strings.HasSuffix(out.String(), "WRONG  there can be more, but here it stops\n") {
		t.Errorf("%d problems, error %v:\n%s", problems, err, &out)
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Error("the text of the attacker goes to the terminal")
	}
}

// There is a limit for a gap, but a large one is still possible. The line after it is good.
func TestALargeGap(t *testing.T) {
	c := newCompany(t)
	first, err := readSecretKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	later := first.forward(100_001)
	save(t, c.state, later.text())
	c.with("x")
	c.check(1, "audit.log, line 1: before it, the numbers 1 to 100000 are missing")

	// Just at the limit.
	k := &check{out: &strings.Builder{}, expected: first}
	for _, test := range []struct {
		number uint64
		want   string
	}{{maxMissing + 2, "much too high"}, {100_000, "was changed"}} {
		k.line("here", fmt.Appendf(nil, `{"n":%d,}`, test.number))
		if text := fmt.Sprint(k.out); !strings.HasSuffix(text, test.want+"\n") || k.expected.Number != 1 {
			t.Errorf("%d: %s", test.number, text)
		}
	}
}
