package files

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("hunter2"), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, good := range map[os.FileMode]bool{
		0o600: true, 0o400: true, 0o700: true,
		0o640: false, 0o620: false, 0o610: false, 0o604: false, 0o602: false, 0o601: false, 0o644: false,
	} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		data, err := ReadSecret(path, 7)
		if good && (string(data) != "hunter2" || err != nil) {
			t.Errorf("%o: %q, error %v", mode, data, err)
		}
		if !good && (data != nil || err == nil || !strings.Contains(err.Error(), path+": other users can read it")) {
			t.Errorf("%o: %q, error %v", mode, data, err)
		}
		// A certificate is not secret, so here the mode makes no difference.
		if data, err := Read(path, 7); string(data) != "hunter2" || err != nil {
			t.Errorf("%o: %q, error %v", mode, data, err)
		}
	}
}

func TestWhatCannotBeRead(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "file")
	if err := os.WriteFile(path, []byte("12345678"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		path: "larger than 7 bytes", path + ".missing": "no such file", folder: "is a directory",
	} {
		for _, read := range []func(string, int64) ([]byte, error){Read, ReadSecret} {
			data, err := read(name, 7)
			if data != nil || err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q, error %v", name, data, err)
			}
		}
	}
}
