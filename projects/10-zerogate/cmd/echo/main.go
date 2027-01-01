// Command echo is a small upstream to try zerogate. It answers with the request that it got, so
// you can see what the gate has changed. It is only for tests: never show it to other people.
//
// With a certificate, it uses TLS. With --client-ca, it also wants a certificate from everybody who comes,
// and the name in it must be "zerogate". So nobody can go around the gate.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"slices"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9001", "address and port")
	certificate := flag.String("cert", "", "certificate for TLS")
	key := flag.String("key", "", "the key of the certificate")
	clientCA := flag.String("client-ca", "", "only take connections from the gate, with a certificate of this CA")
	flag.Parse()
	server := &http.Server{
		Addr:              *listen,
		Handler:           http.HandlerFunc(echo),
		ReadHeaderTimeout: 5 * time.Second,
	}
	if *clientCA != "" {
		server.TLSConfig = onlyTheGate(*clientCA)
	}
	if *certificate == "" && *clientCA == "" {
		log.Printf("echo: listening on http://%s", *listen)
		log.Fatal(server.ListenAndServe())
	}
	log.Printf("echo: listening on https://%s", *listen)
	log.Fatal(server.ListenAndServeTLS(*certificate, *key))
}

func onlyTheGate(path string) *tls.Config {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		log.Fatalf("%s: there is no certificate in it", path)
	}
	return &tls.Config{
		ClientCAs:  pool,
		ClientAuth: tls.RequireAndVerifyClientCert,
		VerifyConnection: func(connection tls.ConnectionState) error {
			// The same CA can also sign for others, so a good signature is not enough.
			if name := connection.PeerCertificates[0].Subject.CommonName; name != "zerogate" {
				return fmt.Errorf("the client is %q, and not the gate", name)
			}
			return nil
		},
	}
}

func echo(w http.ResponseWriter, r *http.Request) {
	// First read everything. After the first byte of the answer, net/http closes the body.
	size, err := io.Copy(io.Discard, r.Body)

	// As plain text, and "nosniff" forbids the browser to see HTML in it.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fmt.Fprintf(w, "%s %s\nHost: %s\n", r.Method, r.RequestURI, r.Host)
	for _, name := range slices.Sorted(maps.Keys(r.Header)) {
		for _, value := range r.Header[name] {
			fmt.Fprintf(w, "%s: %s\n", name, value)
		}
	}
	if size > 0 || err != nil {
		fmt.Fprintf(w, "\nThe body has %d bytes. Error: %v\n", size, err)
	}
}
