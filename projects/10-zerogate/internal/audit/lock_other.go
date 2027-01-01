//go:build !unix

package audit

import (
	"errors"
	"os"
)

func lock(*os.File) error {
	return errors.New("the audit log needs Linux, macOS or BSD")
}
