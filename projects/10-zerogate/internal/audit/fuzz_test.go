package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The attacker can write everything into the log and into the state. He knows the key for the next line, and no
// older one. Only the log as it was can be good.
func FuzzVerify(f *testing.F) {
	// The fuzzer starts many processes, and all of them need the same log. So this key is not random.
	first := Key{Number: 1}
	copy(first.secret[:], "only for this test, and not secret")
	var log []byte
	next := first
	for _, line := range []string{`{"msg":"start"}`, `{"msg":"request","user":"mallory"}`, `{"msg":"stop"}`} {
		log = append(log, next.sign([]byte(line+"\n"))...)
		next = next.next()
	}
	lines := bytes.SplitAfter(log, []byte("\n"))
	for _, bad := range [][]byte{
		log, nil, lines[0], bytes.Join(lines[1:], nil), bytes.ReplaceAll(log, []byte("mallory"), []byte("alice")),
		next.sign([]byte("{\"msg\":\"false\"}\n")), []byte("{\"n\":1,\"mac\":\"\"}\n"), []byte("\x1b[2J\n"),
	} {
		f.Add(bad, next.text())
	}
	// Only one digit of a MAC is different.
	position := bytes.Index(log, []byte(`"mac":"`)) + len(`"mac":"`)
	digit := bytes.Clone(log)
	digit[position] ^= 1
	f.Add(digit, next.text())
	f.Add(lines[0], Key{2, next.secret}.text())
	f.Add(log, []byte("18446744073709551615 00"))
	f.Add(log, []byte{})

	folder := f.TempDir()
	c := company{key: filepath.Join(folder, "key"), state: filepath.Join(folder, "state"), path: filepath.Join(folder, "log")}
	if err := os.WriteFile(c.key, first.text(), 0o600); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data, state []byte) {
		// To jump over ten million lines needs some seconds. There is a test for this, and here it is only slow.
		for line := range bytes.Lines(data) {
			if numberOf(line) > 1000 {
				return
			}
		}
		save(t, c.path, data)
		save(t, c.state, state)
		if key, err := readSecretKey(c.state); err == nil && key.Number > 1000 {
			return
		}
		var out strings.Builder
		good, problems, err := Verify(c.key, c.state, []string{c.path}, &out)
		if err != nil {
			t.Errorf("error %v", err)
		}
		if problems == 0 && !bytes.Equal(data, log) {
			t.Errorf("this log is good: %q", data)
		}
		// Each good line is one of the three, and none counts twice.
		if good > 3 || good > bytes.Count(data, []byte("\n")) {
			t.Errorf("good lines: %d in %q", good, data)
		}
		// Who reads the answer has a terminal, and nothing of the attacker may go there.
		if strings.ContainsFunc(out.String(), func(char rune) bool { return char != '\n' && (char < ' ' || char > '~') }) {
			t.Errorf("the output is %q", &out)
		}
	})
}
