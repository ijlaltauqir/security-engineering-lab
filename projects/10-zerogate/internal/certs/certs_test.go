package certs

import (
	"bytes"
	"crypto/x509"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeca"
)

var hosts = []string{"wiki.example.com", "shop.example.com"}

// folder has the files of one test.
type folder struct {
	t    *testing.T
	path string
}

func newFolder(t *testing.T) folder {
	return folder{t, t.TempDir()}
}

func (f folder) write(name string, parts ...[]byte) string {
	f.t.Helper()
	path := filepath.Join(f.path, name)
	if err := os.WriteFile(path, bytes.Join(parts, nil), 0o600); err != nil {
		f.t.Fatal(err)
	}
	return path
}

// own writes a certificate and its key, and the name of the CA.
func (f folder) own(ca *fakeca.CA, template x509.Certificate) Files {
	f.t.Helper()
	certificate, key := ca.Sign(template)
	return Files{Certificate: f.write("own.pem", certificate), Key: f.write("own.key", key)}
}

func subject(content Content) string {
	return content.Own.Leaf.Subject.CommonName
}

func TestGoodFiles(t *testing.T) {
	f, top := newFolder(t), fakeca.New("top")
	middle := top.Below("middle")
	certificate, key := middle.Sign(fakeca.ForServer(hosts...))
	files := Files{
		Certificate: f.write("own.pem", certificate, middle.PEM()),
		Key:         f.write("own.key", key),
		// Two CAs are normal while a company changes from one to the other. Many files also have a text
		// above each of them.
		CA: f.write("ca.pem", []byte("# the old one\n"), top.PEM(), []byte("\n# the new one\n"), fakeca.New("new").PEM(), []byte("\n\n")),
	}
	w, err := Open(files, hosts, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	got := w.Content()
	if subject(got) != hosts[0] || len(got.Own.Certificate) != 2 {
		t.Errorf("our certificate is %q with %d parts", subject(got), len(got.Own.Certificate))
	}
	if subjects := got.CA.Subjects(); len(subjects) != 2 {
		t.Errorf("there are %d CAs", len(subjects))
	}

	// What is not in the settings stays nil, and the gate must know this.
	w, err = Open(Files{CA: files.CA}, nil, slog.New(slog.DiscardHandler))
	if err != nil || w.Content().Own != nil || w.Content().CA == nil {
		t.Errorf("only a CA: %+v, error %v", w, err)
	}
	log := &bytes.Buffer{}
	w, err = Open(Files{Certificate: files.Certificate, Key: files.Key}, nil, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil || w.Content().Own == nil || w.Content().CA != nil || strings.Contains(log.String(), "ca=") {
		t.Errorf("only a certificate: %+v, error %v, log %s", w, err, log)
	}
}

func TestEveryMistakeIsAnError(t *testing.T) {
	ca := fakeca.New("ca")
	certificate, key := ca.Sign(fakeca.ForServer(hosts...))
	_, otherKey := ca.Sign(fakeca.ForServer(hosts...))
	device, _ := ca.Sign(fakeca.ForClient("laptop"))
	until := func(change func(*x509.Certificate)) []byte {
		template := fakeca.ForServer(hosts...)
		change(&template)
		certificate, key := ca.Sign(template)
		return append(certificate, key...)
	}
	over := until(func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
	early := until(func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) })
	damaged := bytes.Replace(ca.PEM(), []byte("\nMII"), []byte("\n!II"), 1)
	wrong := bytes.Replace(ca.PEM(), []byte("\nMII"), []byte("\nMIA"), 1)

	for _, test := range []struct {
		name                 string
		certificate, key, ca []byte
		want                 string
	}{
		{"the key of another certificate", certificate, otherKey, ca.PEM(), "private key does not match public key"},
		{"no certificate", nil, key, ca.PEM(), "failed to find any PEM data in certificate"},
		{"no key", certificate, nil, ca.PEM(), "failed to find any PEM data in key"},
		{"a damaged key", certificate, key[:len(key)/2], ca.PEM(), "failed to find any PEM data in key"},
		{"changed files", key, certificate, ca.PEM(), "PEM inputs may have been switched"},
		{"over", over, over, ca.PEM(), "this certificate is over since "},
		{"not good yet", early, early, ca.PEM(), "this certificate is not good before "},
		{"too large", append(certificate, make([]byte, maxBytes)...), key, ca.PEM(), "larger than 1048576 bytes"},

		{"no CA", certificate, key, nil, "only 0 of 0 certificates can be read"},
		{"a text", certificate, key, []byte("MIIB"), "only 0 of 0 certificates can be read"},
		// The function of Go reads the good one, and says nothing about the other.
		{"one of two is damaged", certificate, key, append(damaged, ca.PEM()...), "only 1 of 2 certificates can be read"},
		{"the last one is not complete", certificate, key, append(ca.PEM(), ca.PEM()[:100]...), "only 1 of 2 certificates can be read"},
		{"wrong content", certificate, key, append(ca.PEM(), wrong...), "x509: "},
		{"a private key", certificate, key, append(ca.PEM(), key...), "only certificates in it, and no PRIVATE KEY"},
		{"the certificate of a device", certificate, key, device, `"CN=laptop" is not the certificate of a CA`},
	} {
		f := newFolder(t)
		files := Files{f.write("own.pem", test.certificate), f.write("own.key", test.key), f.write("ca.pem", test.ca)}
		w, err := Open(files, hosts, slog.New(slog.DiscardHandler))
		if err == nil || !strings.Contains(err.Error(), test.want) || !strings.Contains(err.Error(), f.path) {
			t.Errorf("%s:\n got %v\nwant %s", test.name, err, test.want)
		}
		if w != nil {
			t.Errorf("%s: there is an error, and also something to use", test.name)
		}
		// The key is one line in the middle of its file.
		if err != nil && strings.Contains(err.Error(), strings.Split(string(key), "\n")[1]) {
			t.Errorf("%s: the key is in the message: %v", test.name, err)
		}
	}
}

func TestTheCertificateMustBeForAllHosts(t *testing.T) {
	ca := fakeca.New("ca")
	for _, test := range []struct {
		names, hosts []string
		want         string
	}{
		{hosts, hosts, ""},
		{[]string{"*.example.com"}, hosts, ""},
		{[]string{"192.0.2.7"}, []string{"192.0.2.7"}, ""},
		{[]string{"other"}, nil, ""}, // for the upstreams, the name makes no difference
		{[]string{"wiki.example.com"}, hosts, "not shop.example.com"},
		{[]string{"*.example.com"}, []string{"example.com"}, "not example.com"},
	} {
		_, err := Open(newFolder(t).own(ca, fakeca.ForServer(test.names...)), test.hosts, slog.New(slog.DiscardHandler))
		if (err == nil) != (test.want == "") || err != nil && !strings.Contains(err.Error(), test.want) {
			t.Errorf("%q for %q: %v", test.names, test.hosts, err)
		}
	}
}

func TestTheKeyIsSecret(t *testing.T) {
	files := newFolder(t).own(fakeca.New("ca"), fakeca.ForServer(hosts...))
	if err := os.Chmod(files.Key, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(files, hosts, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("others can read the key: %v", err)
	}
	// Everybody may see a certificate.
	if err := os.Chmod(files.Key, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(files.Certificate, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(files, hosts, slog.New(slog.DiscardHandler)); err != nil {
		t.Error(err)
	}
	for _, missing := range []Files{
		{Certificate: files.Certificate + "x", Key: files.Key}, {Certificate: files.Certificate, Key: files.Key + "x"}, {CA: files.Key + "x"},
	} {
		if _, err := Open(missing, hosts, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "no such file") {
			t.Errorf("%+v: %v", missing, err)
		}
	}
}

func TestRefresh(t *testing.T) {
	f, ca := newFolder(t), fakeca.New("ca")
	files := f.own(ca, fakeca.ForServer(hosts...))
	files.CA = f.write("ca.pem", ca.PEM())
	log := &bytes.Buffer{}
	w, err := Open(files, hosts, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	first := w.Content()
	// step changes something, and says what the next look must find.
	step := func(name string, changed bool, level, want string) {
		t.Helper()
		before := w.Content()
		log.Reset()
		if got := w.Refresh(); got != changed {
			t.Errorf("%s: changed is %v", name, got)
		}
		if changed == w.Content().same(before) {
			t.Errorf("%s: the content is the wrong one", name)
		}
		if lines := strings.Count(log.String(), "\n"); want == "" && lines != 0 ||
			want != "" && (lines != 1 || !strings.Contains(log.String(), "level="+level) || !strings.Contains(log.String(), want)) {
			t.Errorf("%s: the log says %q", name, log)
		}
	}
	step("nothing has changed", false, "", "")

	certificate, key := ca.Sign(fakeca.ForServer(append([]string{"new"}, hosts...)...))
	f.write("own.pem", certificate)
	step("only the certificate is new", false, "WARN", "private key does not match public key. The old ones stay")
	step("and nobody has repaired it", false, "", "")
	f.write("own.key", key)
	step("now both are new", true, "INFO", "certificate="+files.Certificate+" until=")
	if subject(w.Content()) != "new" || subject(first) == "new" {
		t.Errorf("the certificate is for %q, and before for %q", subject(w.Content()), subject(first))
	}

	f.write("ca.pem")
	step("the CA is gone", false, "WARN", "only 0 of 0 certificates can be read. The old ones stay")
	f.write("ca.pem", fakeca.New("ca").PEM())
	step("another CA with the same name", true, "INFO", "ca="+files.CA)
	// After a repair, the same problem is worth a line again.
	f.write("ca.pem")
	step("the CA is gone again", false, "WARN", "only 0 of 0")
	other, otherKey := ca.Sign(fakeca.ForServer("wiki.example.com"))
	f.write("ca.pem", ca.PEM())
	f.write("own.pem", other)
	f.write("own.key", otherKey)
	step("a name is missing", false, "WARN", "not shop.example.com")
}

// Somebody has forgotten the new certificate. This must be in the log.
func TestOurCertificateEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // the clock here jumps
		template := fakeca.ForServer(hosts...)
		template.NotAfter = time.Now().Add(time.Hour)
		log := &bytes.Buffer{}
		w, err := Open(newFolder(t).own(fakeca.New("ca"), template), hosts, slog.New(slog.NewTextHandler(log, nil)))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		if w.Refresh() || strings.Contains(log.String(), "WARN") {
			t.Errorf("in the last second: %s", log)
		}
		time.Sleep(time.Second)
		if w.Refresh() || w.Refresh() || strings.Count(log.String(), "this certificate is over since") != 1 {
			t.Errorf("one second later: %s", log)
		}
	})
}

func TestSame(t *testing.T) {
	ca := fakeca.New("ca")
	open := func(t *testing.T, parts ...[]byte) Content {
		f := newFolder(t)
		w, err := Open(Files{f.write("a", parts[0]), f.write("b", parts[1]), f.write("c", parts[2])}, nil, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		return w.Content()
	}
	certificate, key := ca.Sign(fakeca.ForClient("gate"))
	a := open(t, certificate, key, ca.PEM())
	// The same certificate with another one behind it is not the same: the clients see both.
	b := open(t, slices.Concat(certificate, ca.PEM()), key, ca.PEM())
	c := open(t, certificate, key, slices.Concat(ca.PEM(), fakeca.New("x").PEM()))
	if !a.same(a) || a.same(b) || a.same(c) || b.same(a) || (Content{}).same(a) || a.same(Content{}) || !(Content{}).same(Content{}) {
		t.Error("same does not see the difference")
	}
}
