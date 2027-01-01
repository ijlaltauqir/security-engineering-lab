// Package files reads small files, and is strict with the secret ones.
package files

import (
	"fmt"
	"io"
	"os"
)

// Read reads a file that everybody may see, such as a certificate.
func Read(path string, limit int64) ([]byte, error) {
	return read(path, limit, false)
}

// ReadSecret reads a password or a private key. If other users of this computer can read the file too,
// this is an error, because then it is not secret.
func ReadSecret(path string, limit int64) ([]byte, error) {
	return read(path, limit, true)
}

func read(path string, limit int64, secret bool) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	// Ask the open file, and not the path. Behind the path, there could be another file now.
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if secret && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: other users can read it (%s). Use chmod 600", path, info.Mode())
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, limit)
	}
	return data, nil
}
