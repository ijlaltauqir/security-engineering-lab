// Package certs reads certificates and private keys from files, and notices when the files change.
package certs

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"slices"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/files"
)

const maxBytes = 1 << 20

// Files are for one direction: for the clients, or for the upstreams. TLS with certificates on both
// sides (mTLS) is the same in both directions: we show who we are, and we check who the other one is.
type Files struct {
	Certificate string // says who we are. Behind it, there can be the certificates up to the CA
	Key         string // proves that it is our certificate
	CA          string // whom we believe if he says who the other side is
}

// Content is what was in the files. What is not in the settings is nil here. Be careful with this: for
// the library of Go, no CA means "all CAs of this computer".
type Content struct {
	Own *tls.Certificate
	CA  *x509.CertPool
}

// read reads all files again. Our certificate must be good today, and for all hosts.
func (f Files) read(hosts []string) (Content, error) {
	var content Content
	if f.Certificate != "" {
		own, err := readOwn(f.Certificate, f.Key)
		if err != nil {
			return Content{}, err
		}
		if err := check(own.Leaf, hosts); err != nil {
			return Content{}, fmt.Errorf("%s: %w", f.Certificate, err)
		}
		content.Own = own
	}
	if f.CA != "" {
		ca, err := readCA(f.CA)
		if err != nil {
			return Content{}, err
		}
		content.CA = ca
	}
	return content, nil
}

func readOwn(certificatePath, keyPath string) (*tls.Certificate, error) {
	certificate, err := files.Read(certificatePath, maxBytes)
	if err != nil {
		return nil, err
	}
	key, err := files.ReadSecret(keyPath, maxBytes)
	if err != nil {
		return nil, err
	}
	// This also finds a key that belongs to another certificate. It happens for a moment, when somebody
	// has copied only one of two new files.
	own, err := tls.X509KeyPair(certificate, key)
	if err != nil {
		return nil, fmt.Errorf("%s and %s: %w", certificatePath, keyPath, err)
	}
	return &own, nil
}

// check finds the mistakes that would otherwise only be seen by the clients.
func check(certificate *x509.Certificate, hosts []string) error {
	now := time.Now()
	if now.Before(certificate.NotBefore) {
		return fmt.Errorf("this certificate is not good before %s", certificate.NotBefore)
	}
	if now.After(certificate.NotAfter) {
		return fmt.Errorf("this certificate is over since %s", certificate.NotAfter)
	}
	for _, host := range hosts {
		if err := certificate.VerifyHostname(host); err != nil {
			return err
		}
	}
	return nil
}

// readCA reads the certificates of one or more CAs. CertPool has a function for this, but it says nothing
// if it cannot read one of them.
func readCA(path string) (*x509.CertPool, error) {
	data, err := files.Read(path, maxBytes)
	if err != nil {
		return nil, err
	}
	wanted, found := bytes.Count(data, []byte("-----BEGIN ")), 0
	pool := x509.NewCertPool()
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%s: there must be only certificates in it, and no %s", path, block.Type)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		// Somebody has taken the wrong file, for example the certificate of one device.
		if !certificate.IsCA {
			return nil, fmt.Errorf("%s: %q is not the certificate of a CA", path, certificate.Subject)
		}
		pool.AddCert(certificate)
		found++
	}
	// Decode jumps over a damaged part. Then somebody would be missing, and nobody would know why.
	if found == 0 || found != wanted {
		return nil, fmt.Errorf("%s: only %d of %d certificates can be read", path, found, wanted)
	}
	return pool, nil
}

// same says if nothing has changed. The key needs no look, because it fits to the certificate.
func (c Content) same(other Content) bool {
	return c.CA.Equal(other.CA) && slices.EqualFunc(c.chain(), other.chain(), bytes.Equal)
}

func (c Content) chain() [][]byte {
	if c.Own == nil {
		return nil
	}
	return c.Own.Certificate
}
