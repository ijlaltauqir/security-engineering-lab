// Package fakeca makes certificates for tests and for the demo. The key of a real CA is a secret that
// must be very safe, because who has it can be everybody. Here, it is only in the memory, and nobody can
// sign with it after the end of the program.
package fakeca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	before = time.Hour // the clock of another computer can be a little slow
	after  = 30 * 24 * time.Hour
)

// CA signs the certificates of others.
type CA struct {
	Certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

// New makes a CA at the top. It signs its own certificate, so nobody can check it. We believe it because
// its file is in our settings.
func New(name string) *CA {
	return newCA(name, nil)
}

// Below makes a CA that is signed by this one. Big companies have this, so that the key at the top can
// stay in a safe.
func (ca *CA) Below(name string) *CA {
	return newCA(name, ca)
}

func newCA(name string, above *CA) *CA {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	template := usual(x509.Certificate{
		Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	})
	if above == nil {
		above = &CA{template, key}
	}
	der := must(x509.CreateCertificate(rand.Reader, template, above.Certificate, key.Public(), above.key))
	return &CA{must(x509.ParseCertificate(der)), key}
}

// PEM is the public part, as it is in a file.
func (ca *CA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate.Raw})
}

// ForServer is a certificate for a program that others call by these names.
func ForServer(hosts ...string) x509.Certificate {
	template := x509.Certificate{
		Subject:     pkix.Name{CommonName: hosts[0]},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, host)
		}
	}
	return template
}

// ForClient is a certificate for somebody who calls others, such as a laptop.
func ForClient(name string) x509.Certificate {
	return x509.Certificate{
		Subject:     pkix.Name{CommonName: name},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
}

// Sign makes a new key and a certificate for it, both as they are in files.
func (ca *CA) Sign(template x509.Certificate) (certificate, key []byte) {
	private := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	der := must(x509.CreateCertificate(rand.Reader, usual(template), ca.Certificate, private.Public(), ca.key))
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(private))})
}

// Save signs a certificate, and writes it to NAME.pem and its key to NAME.key.
func (ca *CA) Save(folder, name string, template x509.Certificate) error {
	certificate, key := ca.Sign(template)
	path := filepath.Join(folder, name)
	if err := os.WriteFile(path+".key", key, 0o600); err != nil {
		return err
	}
	return os.WriteFile(path+".pem", certificate, 0o644)
}

// usual fills in the time if there is none.
func usual(template x509.Certificate) *x509.Certificate {
	if template.NotBefore.IsZero() {
		template.NotBefore = time.Now().Add(-before)
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = time.Now().Add(after)
	}
	return &template
}

// must is good enough for a test program.
func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}
