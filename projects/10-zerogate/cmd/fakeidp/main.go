// Command fakeidp is a small identity provider to try zerogate. It gives a token to everybody who asks,
// for every name. So it is only for tests, and it only listens on this computer. In the demo with containers, this is
// not possible, and there is --listen for it. Its name stays the same, because the browser must find it too.
//
//	curl -s http://127.0.0.1:9100/token -d user=alice                     a token
//	curl -s http://127.0.0.1:9100/token -d user=alice -d groups="a b"     with groups
//	curl -s http://127.0.0.1:9100/token -d user=alice -d audience=shop    for another program
//	curl -s http://127.0.0.1:9100/token -d user=alice -d seconds=-60      a token that is over
//	curl -s http://127.0.0.1:9100/rotate -X POST                          a new key
//	curl -s http://127.0.0.1:9100/keys                                    the public keys
//
// It also has a page for the login in a browser. zerogate sends people there.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
)

const usual = "127.0.0.1:9100"

func main() {
	listen := flag.String("listen", usual, "address and port")
	flag.Parse()
	provider := fakeidp.New("http://" + usual)
	// The same names as in examples/zerogate.json and examples/zerogate-tls.json.
	provider.Register(fakeidp.Client{ID: "zerogate-login", Redirects: []string{
		"http://wiki.localhost:8600/.zerogate/callback",
		"http://shop.localhost:8600/.zerogate/callback",
		"https://wiki.localhost:8443/.zerogate/callback",
		"https://wiki.example.com:8443/.zerogate/callback",
	}})
	server := &http.Server{
		Addr:              *listen,
		Handler:           provider,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("fakeidp: listening on http://%s", *listen)
	log.Fatal(server.ListenAndServe())
}
