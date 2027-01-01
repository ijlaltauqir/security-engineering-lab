package audit

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/files"
)

const (
	maxLine = 8 << 20 // longer than the longest line that the gate can write

	// An attacker can write a number with 19 digits into a line or into the state. Then we would calculate keys
	// for years. So there is a limit for one gap, and after some problems, we stop.
	maxMissing  = 10_000_000
	maxProblems = 20
)

// check goes through the lines, and knows the key that the next one must have.
type check struct {
	out      io.Writer
	expected Key
	good     int
	problems int
}

// Verify reads the files of a log, the oldest one first, and writes each problem to out. It gives the number
// of good lines and of problems. An error means that it could not read something, so nobody knows if the log is good.
func Verify(keyPath, statePath string, logPaths []string, out io.Writer) (good, problems int, err error) {
	first, err := readSecretKey(keyPath)
	if err != nil {
		return 0, 0, err
	}
	if first.Number != 1 {
		return 0, 0, fmt.Errorf("%s: this is a state, and not the key", keyPath)
	}
	// The state comes before the log. If the gate works at the moment, the log can only have more lines than the
	// state says, and this is fine.
	state, stateErr := readKey(statePath, files.Read)

	c := &check{out: out, expected: first}
	for _, path := range logPaths {
		if err := c.file(path); err != nil {
			return c.good, c.problems, fmt.Errorf("%s: %w", path, err)
		}
	}
	if stateErr != nil {
		// The lines can still be good, and after an attack, this is worth a lot. But it is not enough for a "yes".
		c.wrong("%v. So nobody can say if lines are missing at the end", stateErr)
	} else {
		c.end(first, state)
	}
	return c.good, c.problems, nil
}

func (c *check) wrong(format string, values ...any) {
	c.problems++
	if c.problems <= maxProblems {
		fmt.Fprintf(c.out, "WRONG  "+format+"\n", values...)
	}
	if c.problems == maxProblems {
		fmt.Fprintln(c.out, "WRONG  there can be more, but here it stops")
	}
}

func (c *check) file(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	found := lines(file)
	for position := 1; c.problems < maxProblems && found.Scan(); position++ {
		// The position, and never the text. In the text, an attacker could hide commands for the terminal.
		c.line(fmt.Sprintf("%s, line %d", path, position), found.Bytes())
	}
	return found.Err()
}

func (c *check) line(place string, line []byte) {
	number, expected := numberOf(line), c.expected.Number
	switch {
	case number == 0:
		c.wrong("%s: this is not a line of the gate, or it is damaged", place)
		return
	case number < expected:
		c.wrong("%s: number %d is there twice, or at the wrong place", place, number)
		return
	case number-expected > maxMissing:
		c.wrong("%s: number %d is much too high", place, number)
		return
	}
	key := c.expected.forward(number)
	if !key.made(line) {
		c.wrong("%s: number %d was changed", place, number)
		// If it is the number that was changed, it says nothing about the lines before it.
		if number == expected {
			c.expected = key.next()
		}
		return
	}
	if number > expected {
		c.wrong("%s: before it, %s missing", place, numbers(expected, number-1))
	}
	c.good++
	c.expected = key.next()
}

// end finds lines that are missing at the end. There, no later line shows the gap. But who cuts off the end must
// also set back the state, and he would need a key that the gate has forgotten.
func (c *check) end(first, state Key) {
	expected := c.expected.Number
	switch {
	case state.Number > expected+maxMissing:
		c.wrong("the state says that number %d comes next, and this is much too high", state.Number)
	case first.forward(state.Number) != state:
		c.wrong("the state is false, or from another log. So nobody can say if lines are missing at the end")
	case state.Number > expected:
		c.wrong("at the end, %s missing", numbers(expected, state.Number-1))
	}
}

func numbers(from, to uint64) string {
	if from == to {
		return fmt.Sprintf("number %d is", from)
	}
	return fmt.Sprintf("the numbers %d to %d are", from, to)
}

// lines gives each line with its line break. Scanner would normally take it away, and also a "\r" before it, and then
// nobody would notice such a change.
func lines(r io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, maxLine)
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, data[:i+1], nil
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	return scanner
}
