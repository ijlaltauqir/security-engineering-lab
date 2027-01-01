// Package audit is a log in which nobody can change old lines without being noticed.
//
// Each line has a MAC, and each MAC has its own key. From the key of one line, the gate calculates the key of
// the next one, and then forgets the old one. There is no way back. So who breaks into the computer finds
// only the key for the lines that come now, and can change nothing that was there before.
package audit

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/files"
)

const (
	maxKeyFile = 1 << 10

	// endSize is the length of what comes after the text of a line: ,"mac":"(64 digits)"} and a line break.
	endSize = len(`,"mac":""}`) + 2*sha256.Size + 1
)

// Key is for one line of the log. The gate has only the key for the next line. Who verifies the log has
// the first one, and can calculate all others.
type Key struct {
	Number uint64 // of the line. The first one is 1
	secret [sha256.Size]byte
}

// Create makes the two files for a new log. In the beginning, both have the first key in them. Then the gate
// changes the state with each line, and the other file goes to who verifies the log.
func Create(keyPath, statePath string) error {
	key := Key{Number: 1}
	rand.Read(key.secret[:]) // in Go, this never gives an error
	if err := createSecret(statePath, key.text()); err != nil {
		return err
	}
	if err := createSecret(keyPath, key.text()); err != nil {
		os.Remove(statePath) // a state without its key is worth nothing, and the next try would find it
		return err
	}
	return nil
}

// createSecret never writes into a file that is there. It could be the only key of an older log.
func createSecret(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	return errors.Join(err, file.Sync(), file.Close())
}

// text is a key as it is in a file. It always has the same length, so a new one covers the old one.
func (k Key) text() []byte {
	return fmt.Appendf(nil, "%020d %x\n", k.Number, k.secret)
}

func readKey(path string, read func(string, int64) ([]byte, error)) (Key, error) {
	data, err := read(path, maxKeyFile)
	if err != nil {
		return Key{}, err
	}
	number, secret, _ := strings.Cut(strings.TrimSpace(string(data)), " ")
	key := Key{}
	key.Number, err = strconv.ParseUint(number, 10, 64)
	raw, hexErr := hex.DecodeString(secret)
	if err != nil || hexErr != nil || key.Number == 0 || len(raw) != len(key.secret) {
		// Without the content, because it is secret.
		return Key{}, fmt.Errorf("%s: this is not a file from new-log", path)
	}
	copy(key.secret[:], raw)
	return key, nil
}

func readSecretKey(path string) (Key, error) { return readKey(path, files.ReadSecret) }

// hash is HMAC-SHA256. The first word keeps the two uses of a key apart.
func (k Key) hash(use string, text []byte) []byte {
	mac := hmac.New(sha256.New, k.secret[:])
	mac.Write([]byte(use))
	mac.Write(text)
	return mac.Sum(nil)
}

// next is the key for the line after this one. Nobody can calculate this in the other direction.
func (k Key) next() Key {
	next := Key{Number: k.Number + 1}
	copy(next.secret[:], k.hash("next", nil))
	return next
}

// forward is the key for a later line.
func (k Key) forward(number uint64) Key {
	for k.Number < number {
		k = k.next()
	}
	return k
}

// sign takes a line as slog makes it, a JSON object and a line break. It writes the number at the beginning
// and the MAC at the end, so it is still JSON.
func (k Key) sign(line []byte) []byte {
	text := fmt.Appendf(nil, `{"n":%d,`, k.Number)
	text = append(text, line[1:len(line)-len("}\n")]...)
	return append(text, k.end(text)...)
}

func (k Key) end(text []byte) []byte {
	return fmt.Appendf(nil, `,"mac":"%x"}`+"\n", k.hash("line", text))
}

// made says if the gate has written exactly this line with this key. It looks at the bytes, and not at the
// JSON in them. For two programs, the same JSON can mean two things.
func (k Key) made(line []byte) bool {
	if len(line) < endSize {
		return false
	}
	text, end := line[:len(line)-endSize], line[len(line)-endSize:]
	return hmac.Equal(end, k.end(text))
}

// numberOf gives the number that a line says, or 0 if it has none. Before made, this can be a lie.
func numberOf(line []byte) uint64 {
	rest, ok := bytes.CutPrefix(line, []byte(`{"n":`))
	digits, _, more := bytes.Cut(rest, []byte(","))
	number, err := strconv.ParseUint(string(digits), 10, 64)
	if !ok || !more || err != nil {
		return 0
	}
	return number
}
