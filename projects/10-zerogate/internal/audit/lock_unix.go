//go:build unix

package audit

import (
	"fmt"
	"os"
	"syscall"
)

// lock makes sure that only one gate writes a log. Two of them would use the same keys, and then it looks
// as if somebody had changed something. The lock ends with the program, also after a crash.
func lock(file *os.File) error {
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("%s: another gate uses this file: %w", file.Name(), err)
	}
	return nil
}
