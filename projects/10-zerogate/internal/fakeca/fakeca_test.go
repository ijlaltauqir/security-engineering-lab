package fakeca

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

// The certificates of the demo are good for one thing each, and for nothing else.
func TestDemo(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "new", "folder")
	if err := WriteDemo(folder); err != nil {
		t.Fatal(err)
	}
	const server, client = x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth
	good := map[string]struct {
		ca    string
		usage x509.ExtKeyUsage
		host  string
	}{
		"gate":             {"public-ca", server, "wiki.example.com"},
		"wiki":             {"internal-ca", server, "127.0.0.1"},
		"gate-to-upstream": {"internal-ca", client, ""},
		"laptop-7":         {"device-ca", client, ""},
		"laptop-8":         {"device-ca", client, ""},
		"false-laptop-7":   {"", client, ""},
	}
	for name, want := range good {
		path := filepath.Join(folder, name)
		pair, err := tls.LoadX509KeyPair(path+".pem", path+".key")
		if err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(path + ".key"); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: the key has the mode %v, error %v", name, info.Mode(), err)
		}
		for _, ca := range []string{"public-ca", "internal-ca", "device-ca"} {
			data, err := os.ReadFile(filepath.Join(folder, ca+".pem"))
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(data)
			for _, usage := range []x509.ExtKeyUsage{server, client} {
				_, err := pair.Leaf.Verify(x509.VerifyOptions{
					Roots: roots, KeyUsages: []x509.ExtKeyUsage{usage}, DNSName: want.host,
				})
				if (err == nil) != (ca == want.ca && usage == want.usage) {
					t.Errorf("%s with %s for %v: %v", name, ca, usage, err)
				}
			}
		}
	}
}

func TestDemoNeedsAFolder(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteDemo(file); err == nil {
		t.Error("there is a file with this name, and no error")
	}
	if err := New("x").Save(file, "a", ForClient("a")); err == nil {
		t.Error("there is no folder, and no error")
	}
}
