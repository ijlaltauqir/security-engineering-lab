package gate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/certs"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
)

// lookEvery is how often the gate looks if there are new certificates.
const lookEvery = 10 * time.Second

// openCertificates reads the files with the certificates for both sides of the gate.
func (g *Gate) openCertificates(cfg config.Config, log *slog.Logger) (err error) {
	if t := cfg.TLS; t != nil {
		g.onlyDevices = t.RequireClientCertificate
		files := certs.Files{Certificate: t.Certificate, Key: t.Key, CA: t.ClientCA}
		if g.forClients, err = certs.Open(files, cfg.Hosts(), log); err != nil {
			return fmt.Errorf("tls: %w", err)
		}
	}
	if t := cfg.UpstreamTLS; t != nil {
		files := certs.Files{Certificate: t.Certificate, Key: t.Key, CA: t.CA}
		if g.forUpstreams, err = certs.Open(files, nil, log); err != nil {
			return fmt.Errorf("upstream_tls: %w", err)
		}
	}
	return nil
}

// watch looks again and again for new certificates, until ctx is over.
func (g *Gate) watch(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(lookEvery):
			g.refresh()
		}
	}
}

func (g *Gate) refresh() {
	if g.forClients != nil {
		g.forClients.Refresh() // each new connection asks for the content, so there is nothing more to do
	}
	if g.forUpstreams != nil && g.forUpstreams.Refresh() {
		// The open connections began with the old certificates. So they are not used for a new request.
		g.transport.Swap(g.newTransport()).CloseIdleConnections()
	}
}

// clientTLS is for the connections of the clients. Go asks for it at the beginning of each of them, so a
// new certificate needs no restart.
func (g *Gate) clientTLS() *tls.Config {
	return &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		content := g.forClients.Content()
		answer := &tls.Config{
			Certificates: []tls.Certificate{*content.Own},
			MinVersion:   tls.VersionTLS13, // every browser since 2020 has it
			// Not "h2". HTTP/2 is another protocol with its own attacks, and nothing here is tested with it.
			NextProtos: []string{"http/1.1"},
		}
		// Without the "if", a missing CA would mean "all CAs of this computer". Everybody can get a
		// certificate from one of these.
		if content.CA != nil {
			answer.ClientCAs = content.CA
			answer.ClientAuth = tls.VerifyClientCertIfGiven
			if g.onlyDevices {
				answer.ClientAuth = tls.RequireAndVerifyClientCert
			}
		}
		return answer, nil
	}}
}

// device gives the name in the certificate that the client has shown, or nothing if there is none. TLS has
// checked it at the beginning of the connection. But a connection can be open for hours, and maybe the
// certificate is over now, or its CA is not in our file any more. So each request is checked again.
func (g *Gate) device(connection *tls.ConnectionState) (string, error) {
	if connection == nil || len(connection.PeerCertificates) == 0 {
		return "", nil
	}
	certificate, others := connection.PeerCertificates[0], connection.PeerCertificates[1:]
	options := x509.VerifyOptions{
		Roots:         g.forClients.Content().CA,
		Intermediates: x509.NewCertPool(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if options.Roots == nil { // as above, this would be all CAs of this computer
		return "", errors.New("the certificate of the client: there is no CA for it")
	}
	for _, other := range others {
		options.Intermediates.AddCert(other)
	}
	if _, err := certificate.Verify(options); err != nil {
		return "", fmt.Errorf("the certificate of the client: %w", err)
	}
	if certificate.Subject.CommonName == "" {
		return "", errors.New("the certificate of the client: there is no name (CN) in it")
	}
	return certificate.Subject.CommonName, nil
}

// refuseDevice answers somebody with a certificate that is not good any more. He can come back with a new
// one, but only on a new connection, so this one ends here.
func refuseDevice(w http.ResponseWriter, ex *exchange, err error) {
	ex.problem = err.Error()
	w.Header().Set("Connection", "close")
	refuse(w, ex, http.StatusForbidden, "the certificate of this device is not valid")
}

// newTransport makes what speaks to the upstreams.
func (g *Gate) newTransport() *http.Transport {
	// Not http.DefaultTransport. It has no limit for the time until an answer, and it obeys the variable
	// HTTP_PROXY, so our requests could go to somebody else.
	transport := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: g.timeouts.Connect.Duration}).DialContext,
		TLSHandshakeTimeout:    g.timeouts.Connect.Duration,
		ResponseHeaderTimeout:  g.timeouts.Answer.Duration,
		ExpectContinueTimeout:  time.Second,
		IdleConnTimeout:        g.timeouts.Idle.Duration,
		MaxResponseHeaderBytes: maxAnswerHeaderBytes,
		DisableCompression:     true, // give the body on as it is
	}
	if g.forUpstreams != nil {
		content := g.forUpstreams.Content()
		// Here, a missing CA is allowed, and it means "all CAs of this computer". The name of the upstream
		// is checked too, and it comes from the address in the settings.
		transport.TLSClientConfig = &tls.Config{RootCAs: content.CA, MinVersion: tls.VersionTLS12}
		if content.Own != nil {
			transport.TLSClientConfig.Certificates = []tls.Certificate{*content.Own}
		}
	}
	return transport
}
