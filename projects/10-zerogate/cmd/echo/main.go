// Command echo is a small upstream to try zerogate. It answers with the request that it got, so
// you can see what the gate has changed. It is only for tests: never show it to other people.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"slices"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9001", "address and port")
	flag.Parse()
	server := &http.Server{
		Addr:              *listen,
		Handler:           http.HandlerFunc(echo),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("echo: listening on http://%s", *listen)
	log.Fatal(server.ListenAndServe())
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
